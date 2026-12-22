// Package sense flips destinations that are restricted without the VPN into
// the hosts list: the direct request must fail (or answer >= 400, or answer
// honestly with a body that stalls) while the same request through the
// router answers and moves its body. A flip needs RestrictedTicks
// consecutive restricted ticks, so one bad probe proves nothing — with one
// exception, deliberate: when the router cannot serve the domain at all and
// a sweep of the servers finds one that does, the domain flips at once. The
// sweep's answer is itself the evidence that the direct path is refused and
// the tunnel serves; waiting three ticks for a control group that never
// answers would leave the Netflix class unflipped for good.
//
// The candidates come from the router's own access log — everything the
// machine actually asked for beyond the hosts list — and from the watch file.
// Nothing about the candidates leaves the machine except the probe requests
// themselves, which go to their destination: direct, or through the router
// exactly as the flipped host would travel afterwards.
package sense

import (
	"context"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/domainpin"
	"vpn-agent/internal/hosts"
	"vpn-agent/internal/outbound"
	"vpn-agent/internal/pin"
	"vpn-agent/internal/router"
	"vpn-agent/internal/slice"
	"vpn-agent/internal/xrayconfig"
)

const (
	// RestrictedTicks is how many consecutive restricted ticks flip a domain
	// into the hosts list. A silent tick (no router answer) on a restricted
	// direct path neither grows nor resets the counter: it carries no
	// evidence either way. A tick in which the direct path answers resets
	// it, whatever the router did.
	RestrictedTicks = 3

	// MinHits is the journal hit count for a logged domain to become a
	// candidate: a domain asked for once or twice is noise, not a need.
	MinHits = 3

	// DefaultMaxProbes bounds the domains of one run.
	DefaultMaxProbes = 10

	// HealthyCooldown skips re-probing a domain that answered directly
	// recently: its verdict does not change from hour to hour.
	HealthyCooldown = 12 * time.Hour

	// SilentCooldown skips re-probing a domain whose last VPN answer was
	// HTTP but not website-like (400/401/404 root). API and telemetry
	// hosts answer so forever; without a cooldown they re-candidate every
	// run and starve the probe budget of everything the journal picks up.
	SilentCooldown = 6 * time.Hour

	// TimeoutCooldown skips re-probing a domain whose last VPN attempt
	// dropped the connection. Anti-VPN shields (Netflix and alike) kill a
	// fraction of handshakes from datacenter IPs; the next attempt usually
	// goes through, so the retry window is short.
	TimeoutCooldown = 30 * time.Minute

	// ShopBudget bounds the server sweeps of one run. A sweep starts a
	// private xray and asks every server separately, so a tick carries at
	// most one: candidates go first, the pin maintenance takes the rest.
	ShopBudget = 1

	// sweepCooldown is how long a domain that took a sweep waits for the
	// next one. The budget is one per tick, and a domain nobody serves must
	// not take it every tick and starve the rest. Twice the silent clock:
	// a domain whose sweep came back empty is silent too, and its two
	// clocks end together — the sweep clock must outlast it, or the same
	// domain is first in line again the moment both run out.
	sweepCooldown = 2 * SilentCooldown

	// failsToSweep is the failed pin verifications in a row that trigger a
	// new sweep of the servers.
	failsToSweep = 2

	// shopTimeout bounds one request of a sweep; shield drops take seconds,
	// a longer bound would stall the tick on every dead server.
	shopTimeout = 10 * time.Second
)

// probeTimeout bounds one request, direct or through the router; the body
// read shares the budget, a stalled transfer is a verdict, not a hang. A
// variable so tests can shrink it.
var probeTimeout = 4 * time.Second

// Options are the user's knobs of one run; the unexported fields are the
// effects Run replaces, and tests re-point.
type Options struct {
	// DryRun probes and reports, but writes nothing: verdicts and flips stay
	// in the report, the state file keeps its previous ticks.
	DryRun bool

	// MaxProbes bounds one run; <= 0 means DefaultMaxProbes.
	MaxProbes int

	proxy     string // the probe-in inbound
	liveProxy string // the ordinary http inbound
	apply     func(*appdir.Paths, io.Writer, io.Writer) error
	findXray  func(*appdir.Paths) (string, error)
	sweep     func(host, rawURL, current string) (tag string, err error)
	up        func() bool
	outOfDate func(*appdir.Paths) (bool, error)
	capture   func(*appdir.Paths, io.Writer)
}

// candidate is one domain to probe this tick.
type candidate struct {
	host string
	hits int    // journal hits; watch candidates carry watchHits
	url  string // exact probe URL from watch; empty means the bare-host https probe
}

// watchHits marks a candidate that came from the watch file, which has no
// journal count.
const watchHits = -1

// flip is a domain that reached its flip this tick: the URL it was measured
// with ("" is the https root, the pin's default; a watch URL or a shell's
// bundle is kept as it is) and, when a sweep found it, the server that
// serves the domain.
type flip struct {
	host, url, tag string
}

// targetURL is the request both probes make for this candidate.
func (c candidate) targetURL() string {
	if c.url != "" {
		return c.url
	}
	return probeURL(c.host)
}

// tick is one run: its inputs, its budget and its output.
type tick struct {
	ctx       context.Context
	paths     *appdir.Paths
	o         Options
	now       time.Time
	stdout    io.Writer
	stderr    io.Writer
	manual    []string          // the domain rules listed by hand
	servers   []outbound.Server // the subscription
	globalTag string            // the server the whole list rides; "" on the balancer
	released  []string          // the domains watch took off the VPN this tick
	sw        *sweeper          // the sweep budget of the tick
	pins      *domainpin.Pins   // the pinned domains; nil when the file cannot be read
}

// Run probes the candidates of one tick and flips the domains that reached
// RestrictedTicks. The caller holds the lock of paths. Cancelling ctx stops
// a running server sweep.
func Run(ctx context.Context, paths *appdir.Paths, o Options, stdout, stderr io.Writer) error {
	if o.MaxProbes <= 0 {
		o.MaxProbes = DefaultMaxProbes
	}
	if o.proxy == "" {
		// The VPN-path probe must go through the inbound that routes
		// everything to the VPN target: for a not-yet-listed domain the
		// ordinary inbound would ride the same direct path as the direct
		// probe, and there would be no evidence either way.
		o.proxy = appdir.ProbeProxyURL()
	}
	if o.liveProxy == "" {
		// Проверка закреплений идёт обычным инбаундом xray, минуя фронт:
		// hosts-правило и своё закрепление — тот же путь, каким домен ходит у
		// пользователя, а probe-in обходит закрепления.
		o.liveProxy = appdir.RouterHTTPProxyURL()
	}
	if o.apply == nil {
		o.apply = func(p *appdir.Paths, out, errw io.Writer) error { return slice.Apply(p, slice.Options{}, out, errw) }
	}
	if o.findXray == nil {
		o.findXray = router.FindXray
	}
	if o.up == nil {
		o.up = router.Up
	}
	if o.outOfDate == nil {
		o.outOfDate = slice.OutOfDate
	}
	if o.capture == nil {
		o.capture = slice.SyncCapture
	}
	t := &tick{ctx: ctx, paths: paths, o: o, now: time.Now(), stdout: stdout, stderr: stderr}
	return t.run()
}

func (t *tick) run() error {
	// Without the router there is no control group: a direct failure would
	// read as a restriction, and a pin could be swept onto a random server.
	if !t.o.up() {
		fmt.Fprintln(t.stdout, "vpn-sense: роутер не запущен, такт пропущен")
		return nil
	}
	// The router runs the config the files build before anything is measured
	// through it: a hosts section written for an Apply that never ran — the
	// process died between the two — would leave its domains listed and off
	// the VPN, and adoption makes sure none of them flips again.
	stale, err := t.o.outOfDate(t.paths)
	if err != nil {
		return err
	}
	if stale && t.o.DryRun {
		fmt.Fprintln(t.stdout, "vpn-sense: "+t.mark()+"config.json не соответствует hosts и закреплениям, применил бы его")
	} else if stale {
		fmt.Fprintln(t.stdout, "vpn-sense: config.json не соответствует hosts и закреплениям, применяю")
		if err := t.o.apply(t.paths, t.stdout, t.stderr); err != nil {
			return err
		}
	}
	// pf забывает правила на перезагрузке, а anchor — единственный путь
	// RTC-пакетов до роутера: он возвращается до проб и без перезапуска, если
	// загруженное правило уже то самое.
	if !t.o.DryRun {
		t.o.capture(t.paths, t.stderr)
	}
	servers, err := outbound.Load(t.paths.Servers)
	if err != nil {
		return err
	}
	t.servers = servers
	// Глобальный таргет — сервер из selected.json; без валидного пина
	// роутер живёт на leastPing-балансере, который раскидывает соединения
	// одного сайта по разным адресам, поэтому фан-аут в закрепление не
	// годится.
	pinned, err := pin.Load(t.paths.Pin)
	if err != nil {
		fmt.Fprintf(t.stderr, "vpn-sense: %v, закрепления едут через общий таргет\n", err)
	}
	if tag := xrayconfig.TargetTag(servers, pinned.Target(servers)); tag != xrayconfig.BalancerTag {
		t.globalTag = tag
	}
	// Только часть выше секции: запись в секции — это не ручная, и она не
	// должна вытеснять саму себя из fresh при следующем флипе.
	manualEntries, err := readManual(t.paths.Hosts)
	if err != nil {
		return err
	}
	domains, _, rejected := hosts.Classify(manualEntries)
	for _, r := range rejected {
		fmt.Fprintf(t.stderr, "vpn-sense: %s — запись пропущена\n", r)
	}
	t.manual = domains

	st, err := Load(t.paths.Sense)
	if err != nil {
		return err
	}
	t.adoptSection(st)

	// Смена глобального таргета — все закрепления к проверке на этом тике:
	// сайты должны переехать за один тик, а не за полдня. Первое
	// появление пина — тоже смена.
	globalChanged := st.Global != t.globalTag
	st.Global = t.globalTag

	watch, never, skipped, err := readWatch(t.paths.Watch)
	if err != nil {
		return err
	}
	for _, s := range skipped {
		fmt.Fprintf(t.stderr, "vpn-sense: watch: %s пропущен\n", s)
	}
	journal, err := readJournal(t.paths.Log)
	if err != nil {
		return err
	}
	cands := candidates(t.manual, never, watch, journal, st, t.o.MaxProbes, t.now)
	t.sw = &sweeper{tick: t, left: ShopBudget}
	// The pins are read before the probes: a sweep that finds a server for a
	// domain must know whether the answer can be recorded at all.
	t.pins = t.loadPins()
	t.release(st, never)

	var flips []flip
	if len(cands) > 0 {
		fromWatch := 0
		for _, c := range cands {
			if c.hits == watchHits {
				fromWatch++
			}
		}
		fmt.Fprintf(t.stdout, "vpn-sense: кандидатов: %d (%d из watch, %d из журнала)\n", len(cands), fromWatch, len(cands)-fromWatch)
		flips = t.probeAll(st, cands)
	} else {
		fmt.Fprintln(t.stdout, "vpn-sense: кандидатов нет")
	}

	pinsTouched, pinsRepinned := false, false
	if t.pins != nil {
		pinsTouched, pinsRepinned = t.maintain(st, t.pins, globalChanged)
	}
	pinsChanged := pinsTouched || len(t.released) > 0 || t.sticky(flips)

	needApply := len(flips) > 0 || pinsRepinned || len(t.released) > 0
	if needApply {
		now := t.now.Format(time.RFC3339)
		for _, f := range flips {
			e := st.entry(f.host)
			e.Ticks, e.Flipped, e.Since = 0, true, now
		}
		if t.o.DryRun {
			for _, f := range flips {
				fmt.Fprintf(t.stdout, "vpn-sense: --dry-run: записал бы %s в hosts\n", f.host)
				tag := f.tag
				if tag == "" {
					tag = t.globalTag
				}
				if tag != "" {
					fmt.Fprintf(t.stdout, "vpn-sense: --dry-run: закрепил бы %s за %s\n", f.host, tag)
				}
			}
			return nil // the ticks of this probe stay in the report only
		}
		if err := t.ctx.Err(); err != nil {
			// A SIGTERM that arrived during the probes: nothing is rewritten
			// or restarted half-way out of the door.
			return fmt.Errorf("тик прерван, hosts и закрепления не менялись: %w", err)
		}
		if err := t.flip(st, flips, pinsChanged); err != nil {
			return err
		}
	} else if pinsChanged && !t.o.DryRun && t.pins != nil {
		if err := t.pins.Save(t.paths.DomainPins); err != nil {
			return err
		}
	}
	if t.o.DryRun {
		return nil // the ticks of this probe stay in the report only
	}
	// Save идёт после Apply намеренно: если запись state упадёт при живой
	// секции, домены просто снова станут кандидатами и перевернутся заново.
	// Обратный порядок хуже — Flipped-флаг без секции в hosts остановил бы
	// их повторную пробу навсегда.
	return st.Save(t.paths.Sense)
}

// loadPins reads domain-pins.json; nil when it cannot be read, in which case
// the tick writes nothing into it.
func (t *tick) loadPins() *domainpin.Pins {
	pins, err := domainpin.Load(t.paths.DomainPins)
	if err != nil {
		fmt.Fprintf(t.stderr, "vpn-sense: %v, обслуживание закреплений пропущено\n", err)
		return nil
	}
	return pins
}

// identity is what the server behind tag is regardless of address and tag.
func (t *tick) identity(tag string) string {
	return outbound.Identity(outbound.ByTag(t.servers, tag))
}

// mark prefixes the messages of a rehearsal.
func (t *tick) mark() string {
	if t.o.DryRun {
		return "--dry-run: "
	}
	return ""
}

// adoptSection takes the dated lines of the managed hosts section that the
// state does not know: a lost sense-state.json must not silently drop them
// at the next flip. A line without a date was not written here — it is a
// line appended by hand, and updateAutoSection moves it above the marker.
func (t *tick) adoptSection(st *State) {
	data, err := os.ReadFile(t.paths.Hosts)
	if err != nil {
		return // readManual reports the file
	}
	_, auto := hosts.SplitAt(string(data))
	var adopted []string
	for _, e := range sectionEntries(auto) {
		if e.since == "" {
			continue
		}
		if _, known := st.Domains[e.host]; known {
			continue
		}
		entry := st.entry(e.host)
		entry.Flipped = true
		entry.Since = sectionSince(e.since)
		adopted = append(adopted, e.host)
	}
	if len(adopted) == 0 {
		return
	}
	slices.Sort(adopted)
	fmt.Fprintf(t.stdout, "vpn-sense: в sense-state.json нет записей секции hosts, усыновляю: %s\n", strings.Join(adopted, ", "))
}

// excluded reports whether a watch exclusion covers the domain: `-example.com`
// excludes the domain and everything under it.
func excluded(never []string, domain string) bool { return hosts.Covers(never, domain) }

// release takes the domains watch excluded (-host, subdomains included) off
// the VPN: out of the managed section and out of the pins, in one tick, and
// never candidates again (admit refuses them too). A domain the user listed
// by hand keeps its manual line; only the pin goes.
func (t *tick) release(st *State, never []string) {
	if len(never) == 0 {
		return
	}
	mark := t.mark()
	for _, host := range st.flipped() {
		if !excluded(never, host) {
			continue
		}
		e := st.entry(host)
		e.Flipped, e.Ticks, e.Verdict = false, 0, ""
		fmt.Fprintf(t.stdout, "vpn-sense: %s%s: исключён в watch, возвращаю на прямой доступ\n", mark, host)
		t.released = append(t.released, host)
	}
	if t.pins == nil {
		return
	}
	for _, domain := range t.pins.Sorted() {
		if !excluded(never, domain) {
			continue
		}
		delete(t.pins.Domains, domain)
		fmt.Fprintf(t.stdout, "vpn-sense: %s%s: исключён в watch, закрепление удалено\n", mark, domain)
		if !slices.Contains(t.released, domain) {
			t.released = append(t.released, domain)
		}
	}
}

// sticky pins every fresh flip to one address — the server the sweep found
// for the domain, else the shared target that just answered the probe — so
// one site leaves from one address for as long as the server answers. On the
// balancer there is no single exit to pin to, and without a readable pins
// file nothing is written: the domain then rides the shared target unpinned.
func (t *tick) sticky(flips []flip) bool {
	changed := false
	for _, f := range flips {
		tag := f.tag
		if tag == "" {
			tag = t.globalTag
		}
		if tag == "" || t.pins == nil {
			continue
		}
		t.pins.Pin(f.host, tag, f.url, t.identity(tag), t.now)
		changed = true
	}
	return changed
}
