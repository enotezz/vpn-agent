// Package sense flips destinations that are restricted without the VPN into
// the hosts list: the direct request must fail (or answer >= 400) while the
// same request through the router answers. A flip needs RestrictedTicks
// consecutive restricted ticks, so one bad probe proves nothing.
//
// The candidates come from the router's own access log — everything the
// machine actually asked for beyond the hosts list — and from the watch file.
// Nothing about the candidates leaves the machine except the probe requests
// themselves, which go to their destination: direct, or through the router
// exactly as the flipped host would travel afterwards.
package sense

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/hosts"
	"vpn-agent/internal/outbound"
	"vpn-agent/internal/pin"
	"vpn-agent/internal/probe"
	"vpn-agent/internal/router"
	"vpn-agent/internal/shop"
	"vpn-agent/internal/slice"
	"vpn-agent/internal/xrayconfig"
)

const (
	// RestrictedTicks is how many consecutive restricted ticks flip a domain
	// into the hosts list. A silent tick (no router answer) neither grows
	// nor resets the counter: it carries no evidence either way.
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

	// shopTimeout bounds one request of a sweep; shield drops take seconds,
	// a longer bound would stall the tick on every dead server.
	shopTimeout = 10 * time.Second
)

// probeTimeout bounds one request, direct or through the router; the body
// read shares the budget, a stalled transfer is a verdict, not a hang. A
// variable so tests can shrink it.
var probeTimeout = 4 * time.Second

// Options of one sense run.
type Options struct {
	// DryRun probes and reports, but writes nothing: verdicts and flips stay
	// in the report, the state file keeps its previous ticks.
	DryRun bool

	// MaxProbes bounds one run; <= 0 means DefaultMaxProbes.
	MaxProbes int

	// Proxy is the router's http inbound; empty means the live port.
	Proxy string

	// Apply rebuilds the router config and restarts it; the default is
	// slice.Apply, which assumes the caller holds the lock. Tests replace it.
	Apply func(paths *appdir.Paths, stdout, stderr io.Writer) error

	// LiveProxy is the router's ordinary http inbound; the pin verification
	// takes it because the domain pins live in its rules, and probe-in goes
	// around them. Empty means the live port. Tests replace it.
	LiveProxy string

	// FindXray locates xray for a server sweep; the default is the router
	// lookup. Tests replace it.
	FindXray func() (string, error)

	// Sweep shops one URL across the servers: the tag of a server whose exit
	// answers it, "" when none does; an error disables shopping for the tick.
	// The default sweep runs a private xray. Tests replace it.
	Sweep func(host, rawURL, current string) (tag string, err error)
}

// candidate is one domain to probe this tick.
type candidate struct {
	host string
	hits int    // journal hits; watch candidates have none
	url  string // exact probe URL from watch; empty means the bare-host https probe
}

// targetURL is the request both probes make for this candidate.
func (c candidate) targetURL() string {
	if c.url != "" {
		return c.url
	}
	return probeURL(c.host)
}

// Run probes the candidates of one tick and flips the domains that reached
// RestrictedTicks. The caller holds the lock of paths.
func Run(paths *appdir.Paths, o Options, stdout, stderr io.Writer) error {
	if o.MaxProbes <= 0 {
		o.MaxProbes = DefaultMaxProbes
	}
	if o.Apply == nil {
		o.Apply = func(p *appdir.Paths, out, errw io.Writer) error {
			return slice.Apply(p, slice.Options{}, out, errw)
		}
	}
	if o.Proxy == "" {
		// The VPN-path probe must go through the inbound that routes
		// everything to the VPN target: for a not-yet-listed domain the
		// ordinary inbound would ride the same direct path as the direct
		// probe, and there would be no evidence either way.
		o.Proxy = fmt.Sprintf("http://127.0.0.1:%d", appdir.ProbePort)
	}
	if o.LiveProxy == "" {
		// Проверка закреплений идёт обычным инбаундом: hosts-правило и своё
		// закрепление — тот же путь, каким домен ходит у пользователя, а
		// probe-in обходит закрепления.
		o.LiveProxy = fmt.Sprintf("http://127.0.0.1:%d", appdir.HTTPPort)
	}
	if o.FindXray == nil {
		o.FindXray = router.FindXray
	}
	now := time.Now()

	// Глобальный таргет — сервер из selected.json; без валидного пина
	// роутер живёт на leastPing-балансере, который раскидывает соединения
	// одного сайта по разным адресам, поэтому фан-аут в закрепление не
	// годится.
	globalTag := ""
	if servers, err := outbound.Load(paths.Servers); err == nil {
		pinned := ""
		if state, err := pin.Load(paths.Pin); err == nil && state.Tag != "" && outbound.HasTag(servers, state.Tag) {
			pinned = state.Tag
		}
		if tag := xrayconfig.TargetTag(servers, pinned); tag != xrayconfig.BalancerTag {
			globalTag = tag
		}
	}
	// Только часть выше секции: запись в секции — это не ручная, и она не
	// должна вытеснять саму себя из fresh при следующем флипе.
	manualEntries, err := ReadManual(paths.Hosts)
	if err != nil {
		return err
	}
	manual, _, err := hosts.Classify(manualEntries)
	if err != nil {
		return err
	}

	st, err := Load(paths.Sense)
	if err != nil {
		return err
	}

	// Смена глобального таргета — все закрепления к проверке на этом тике:
	// сайты должны переехать за ≤30 минут, а не за полдня.
	globalChanged := st.Global != "" && st.Global != globalTag
	st.Global = globalTag

	watch, skipped, err := readWatch(paths.Watch)
	if err != nil {
		return err
	}
	for _, s := range skipped {
		fmt.Fprintf(stderr, "vpn-sense: watch: %s пропущен\n", s)
	}

	journal, err := ReadJournal(paths.Log)
	if err != nil {
		return err
	}

	cands := candidates(manual, watch, journal, st, o.MaxProbes, now)

	sw := &sweeper{paths: paths, o: o, left: ShopBudget, stdout: stdout, stderr: stderr}

	var flips []string
	shopPins := map[string]pinned{}
	if len(cands) > 0 {
		fmt.Fprintf(stdout, "vpn-sense: кандидатов: %d (%d из watch, %d из журнала)\n",
			len(cands), countWatch(cands), len(cands)-countWatch(cands))
		flips, shopPins = probeAll(o, st, cands, now, sw.sweep, stdout, stderr)
	} else {
		fmt.Fprintln(stdout, "vpn-sense: кандидатов нет")
	}

	pins, pinsTouched, pinsRepinned := maintain(paths, o, sw, globalTag, globalChanged, now, stdout, stderr)

	// Sticky exits: каждый свежий флип закрепляется за глобальный таргет —
	// тот сервер, что только что ответил пробе через probe-in. Один сайт
	// ходит с одного адреса, пока сервер отвечает; перебор кладёт свой
	// ответ поверх.
	if len(flips) > 0 && globalTag != "" {
		if pins == nil {
			pins = &shop.Pins{Domains: map[string]*shop.Pin{}}
		}
		for _, host := range flips {
			if _, swept := shopPins[host]; !swept {
				pins.Pin(host, globalTag, "", now)
				pinsTouched = true
			}
		}
	}
	// Флипы перебора закрепляются тем же движением: сервер, ответивший во
	// время перебора, попадает в domain-pins.json до Apply.
	for host, p := range shopPins {
		if pins == nil {
			pins = &shop.Pins{Domains: map[string]*shop.Pin{}}
		}
		pins.Pin(host, p.tag, p.url, now)
	}
	pinsChanged := pinsTouched || len(shopPins) > 0
	needApply := len(flips) > 0 || pinsRepinned

	if needApply {
		for _, host := range flips {
			e := st.entry(host)
			e.Ticks, e.Flipped, e.Since = 0, true, now.UTC().Format(time.RFC3339)
		}
		if o.DryRun {
			for _, host := range flips {
				fmt.Fprintf(stdout, "vpn-sense: --dry-run: записал бы %s в hosts\n", host)
				if globalTag != "" {
					tag := globalTag
					if p, swept := shopPins[host]; swept {
						tag = p.tag
					}
					fmt.Fprintf(stdout, "vpn-sense: --dry-run: закрепил бы %s за %s\n", host, tag)
				}
			}
			return nil // the ticks of this probe stay in the report only
		}
		if err := flip(paths, o, st, manual, len(flips) > 0, pins, pinsChanged, now, stdout, stderr); err != nil {
			return err
		}
	} else if pinsChanged && !o.DryRun && pins != nil {
		if err := pins.Save(paths.DomainPins); err != nil {
			return err
		}
	}
	if o.DryRun {
		return nil // the ticks of this probe stay in the report only
	}
	// Save идёт после Apply намеренно: если запись state упадёт при живой
	// секции, домены просто снова станут кандидатами и перевернутся заново.
	// Обратный порядок хуже — Flipped-флаг без секции в hosts остановил бы
	// их повторную пробу навсегда.
	return st.Save(paths.Sense)
}

// probeAll probes every candidate twice — direct and through the router — and
// folds the verdicts into the state. It returns the domains that reached
// RestrictedTicks this tick and the pins a sweep found for them: a domain the
// whole VPN target cannot serve flips only when some single server answers.
func probeAll(o Options, st *State, cands []candidate, now time.Time, sweep func(host, rawURL, current string) (string, error), stdout, stderr io.Writer) ([]string, map[string]pinned) {
	var flips []string
	pins := map[string]pinned{}
	last := now.UTC().Format(time.RFC3339)
	for _, c := range cands {
		e := st.entry(c.host)
		router := probe.ThroughRouter(o.Proxy, c.targetURL(), probeTimeout, reachable)
		if router.Err != nil {
			// Анти-VPN шилды крупных сервисов (Netflix и похожие) вероятностно
			// роняют рукопожатия с датацентровых IP: один повтор даёт второй
			// шанс получить честный вердикт этим же тиком.
			router = probe.ThroughRouter(o.Proxy, c.targetURL(), probeTimeout, reachable)
		}
		if !routerAnswered(router) {
			// The router side is the control group: without it there is no
			// evidence — the site may be down for everyone. A dropped
			// connection and an HTTP-but-not-a-website answer cool down on
			// different clocks: a drop is likely transient. Когда ограничен
			// и прямой путь, виноват exit-адрес таргета — шилды отклоняют
			// адреса по одному: домен ищет сервер, который его отвечает.
			direct := probe.Direct(c.targetURL(), probeTimeout, reachable)
			if sweep != nil && restrictedAnswer(direct) {
				if tag, err := sweep(c.host, c.targetURL(), ""); err == nil && tag != "" {
					e.Verdict, e.Last = verdictRestricted, last
					flips = append(flips, c.host)
					pins[c.host] = pinned{tag: tag, url: c.targetURL()}
					fmt.Fprintf(stdout, "vpn-sense: %s: сервер %s отвечает — переворачиваю и закрепляю\n", c.host, tag)
					continue
				}
			}
			switch {
			case router.Err != nil:
				e.Verdict, e.Last = verdictTimeout, last
			case router.Throttled():
				// Душёная передача через VPN — тоже «нет ответа», и тоже
				// короткий кулдаун: часто это шилд, а не свойство сервера.
				e.Verdict, e.Last = verdictTimeout, last
			default:
				e.Verdict, e.Last = verdictSilent, last
			}
			reason := fmt.Errorf("status %d", router.Status)
			if router.Err != nil {
				reason = router.Err
			} else if router.Throttled() {
				reason = fmt.Errorf("передача встала на %d КБ", router.Bytes/1024)
			}
			fmt.Fprintf(stderr, "vpn-sense: %s: через VPN ответа нет (%v), вывода нет\n", c.host, reason)
			continue
		}
		direct := probe.Direct(c.targetURL(), probeTimeout, reachable)
		switch {
		case direct.Err != nil:
			e.Ticks++
			e.Verdict = verdictRestricted
			fmt.Fprintf(stdout, "vpn-sense: %s: напрямую не отвечает (%v), через VPN %d — ограничен, тик %d/%d\n",
				c.host, direct.Err, router.Status, e.Ticks, RestrictedTicks)
		case direct.Status >= 400:
			e.Ticks++
			e.Verdict = verdictRestricted
			fmt.Fprintf(stdout, "vpn-sense: %s: напрямую %d, через VPN %d — ограничен, тик %d/%d\n",
				c.host, direct.Status, router.Status, e.Ticks, RestrictedTicks)
		case direct.Throttled():
			// linear.app класс: заголовки честные, тело не едет. Меряем
			// байты, а не только коды.
			e.Ticks++
			e.Verdict = verdictRestricted
			fmt.Fprintf(stdout, "vpn-sense: %s: напрямую 200, но передача встала на %d КБ, через VPN %d КБ — ограничен, тик %d/%d\n",
				c.host, direct.Bytes/1024, router.Bytes/1024, e.Ticks, RestrictedTicks)
		default:
			reset := ""
			if e.Ticks > 0 {
				reset = ", счётчик сброшен"
			}
			fmt.Fprintf(stdout, "vpn-sense: %s: напрямую %d, через VPN %d — доступен%s\n",
				c.host, direct.Status, router.Status, reset)
			e.Ticks, e.Verdict = 0, verdictOK
		}
		e.Last = last
		if e.Ticks >= RestrictedTicks {
			flips = append(flips, c.host)
		}
	}
	return flips, pins
}

// pinned is the outcome of a sweep: the tag to pin and the URL the verdict
// was measured with, so the maintenance repeats the same request.
type pinned struct {
	tag, url string
}

// flip appends the flipped domains to the managed hosts section, saves the
// pins, and applies the new config. A rejected config rolls both files back:
// the working router must not inherit a hosts list or a pin xray cannot
// accept. Run returns the error before saving the state, so the ticks of this
// tick stay unsaved and the next restricted tick flips again.
func flip(paths *appdir.Paths, o Options, st *State, manual []string, sectionDirty bool, pins *shop.Pins, pinsChanged bool, now time.Time, stdout, stderr io.Writer) error {
	add := st.flipped()
	var fresh []string
	for _, host := range add {
		// The user may have added a flipped domain by hand above the marker;
		// a second rule for it would be a duplicate.
		if !hosts.Covers(manual, host) {
			fresh = append(fresh, host)
		}
	}
	mode := os.FileMode(0o644)
	if fi, err := os.Stat(paths.Hosts); err == nil {
		mode = fi.Mode().Perm()
	}
	backup, err := os.ReadFile(paths.Hosts)
	if err != nil {
		return err
	}
	var pinsBackup []byte
	pinsWere := false
	if pinsChanged {
		pinsBackup, pinsWere = readPins(paths.DomainPins)
	}
	if sectionDirty {
		var lines []string
		for _, host := range fresh {
			date := now.Format("2006-01-02")
			if t, err := time.Parse(time.RFC3339, st.entry(host).Since); err == nil {
				date = t.Format("2006-01-02") // дата первого флипа не переезжает
			}
			lines = append(lines, host+" # с "+date)
		}
		if err := UpdateAutoSection(paths.Hosts, lines); err != nil {
			return err
		}
	}
	if pinsChanged && pins != nil {
		if err := pins.Save(paths.DomainPins); err != nil {
			return err
		}
	}
	if err := o.Apply(paths, stdout, stderr); err != nil {
		if restore := os.WriteFile(paths.Hosts, backup, mode); restore != nil {
			err = errors.Join(err, fmt.Errorf("к тому же не удалось откатить %s: %v", paths.Hosts, restore))
		}
		if pinsChanged {
			if restore := restorePins(paths.DomainPins, pinsBackup, pinsWere); restore != nil {
				err = errors.Join(err, fmt.Errorf("к тому же не удалось откатить %s: %v", paths.DomainPins, restore))
			}
		}
		return fmt.Errorf("конфиг не принят, hosts откачен: %w", err)
	}
	if len(fresh) > 0 {
		fmt.Fprintf(stdout, "vpn-sense: в hosts добавлено: %s\n", strings.Join(fresh, ", "))
	}
	return nil
}

// maintain re-verifies every due pin through the ordinary inbound — the same
// rules the user's requests take — and re-shops the pins whose server stopped
// answering twice in a row. It returns the pins (nil when the file cannot be
// read: the tick skips the maintenance and writes nothing), whether anything
// changed in them, and whether a re-pin needs a config rebuild.
func maintain(paths *appdir.Paths, o Options, sw *sweeper, globalTag string, force bool, now time.Time, stdout, stderr io.Writer) (*shop.Pins, bool, bool) {
	pins, err := shop.Load(paths.DomainPins)
	if err != nil {
		fmt.Fprintf(stderr, "vpn-sense: %v, обслуживание закреплений пропущено\n", err)
		return nil, false, false
	}
	domains := pins.Sorted()
	if len(domains) == 0 {
		return pins, false, false
	}
	touched, repinned := false, false
	var failing []string
	for _, domain := range domains {
		if !force && !pins.Due(domain, now) {
			continue
		}
		e := pins.Domains[domain]
		target := e.URL
		if target == "" {
			target = probeURL(domain)
		}
		answer := probe.ThroughRouter(o.LiveProxy, target, probeTimeout, reachable)
		if routerAnswered(answer) {
			pins.Verified(domain, now, true)
			touched = true
			continue
		}
		pins.Verified(domain, now, false)
		touched = true
		reason := fmt.Errorf("status %d", answer.Status)
		if answer.Err != nil {
			reason = answer.Err
		} else if answer.Throttled() {
			reason = fmt.Errorf("передача встала на %d КБ", answer.Bytes/1024)
		}
		fmt.Fprintf(stdout, "vpn-sense: %s: закреплённый сервер %s не ответил (%v), попытка %d из %d\n",
			domain, e.Tag, reason, e.Fails, shop.FailsToShop)
		if e.Fails >= shop.FailsToShop {
			failing = append(failing, domain)
		}
	}
	mark := ""
	if o.DryRun {
		mark = "--dry-run: "
	}
	for _, domain := range failing {
		e := pins.Domains[domain]
		target := e.URL
		if target == "" {
			target = probeURL(domain)
		}
		// Сначала дешёвый путь: если глобальный таргет отвечает за домен,
		// пин перекладывается на него одним запросом — так сайты мигрируют
		// вслед за глобальным пином без перебора.
		if globalTag != "" && globalTag != e.Tag {
			answer := probe.ThroughRouter(o.Proxy, target, probeTimeout, reachable)
			if routerAnswered(answer) {
				pins.Pin(domain, globalTag, target, now)
				repinned = true
				fmt.Fprintf(stdout, "vpn-sense: %s%s: глобальный таргет %s отвечает, перекладываю с %s\n", mark, domain, globalTag, e.Tag)
				continue
			}
		}
		if sw.left <= 0 {
			break // бюджет перебора съели кандидаты, домен ждёт следующего тика
		}
		tag, err := sw.sweep(domain, target, e.Tag)
		if err != nil {
			break // перебор сломался до конца тика
		}
		switch {
		case tag == "":
			fmt.Fprintf(stdout, "vpn-sense: %s: ни один сервер не ответил, закрепление за %s остаётся\n", domain, e.Tag)
		case tag == e.Tag:
			pins.Verified(domain, now, true)
			fmt.Fprintf(stdout, "vpn-sense: %s: сервер %s подтвердился при переборе, остаётся\n", domain, tag)
		default:
			pins.Pin(domain, tag, target, now)
			repinned = true
			fmt.Fprintf(stdout, "vpn-sense: %s%s: сервер %s перестал отвечать, закрепляю %s\n", mark, domain, e.Tag, tag)
		}
	}
	return pins, touched, repinned
}

// sweeper runs the server sweeps of one tick and bounds them.
type sweeper struct {
	paths    *appdir.Paths
	o        Options
	left     int
	disabled bool
	stdout   io.Writer
	stderr   io.Writer
}

// sweep shops one URL across the servers: the tag of a server whose exit
// answers it, keeping current while it still answers. An error result breaks
// the sweeps of the tick — a broken xray or server list stays broken within
// it; "" with a nil error just means nobody answered or the budget is gone.
func (s *sweeper) sweep(host, rawURL, current string) (string, error) {
	if s.left <= 0 || s.disabled {
		return "", nil
	}
	s.left--
	tag, err := s.sweepNow(host, rawURL, current)
	if err != nil {
		s.disabled = true
		return "", err
	}
	return tag, nil
}

// sweepNow is one sweep: the injected Options.Sweep, or the real thing — a
// private xray asked through every server of the list.
func (s *sweeper) sweepNow(host, rawURL, current string) (string, error) {
	if s.o.Sweep != nil {
		return s.o.Sweep(host, rawURL, current)
	}
	xray, err := s.o.FindXray()
	if err != nil {
		return "", err
	}
	servers, err := outbound.Load(s.paths.Servers)
	if err != nil {
		return "", err
	}
	results, err := shop.Probe(xray, servers, rawURL, shop.Options{Timeout: shopTimeout})
	if err != nil {
		return "", err
	}
	tag, ok := shop.Pick(results, current)
	if !ok {
		fmt.Fprintf(s.stdout, "vpn-sense: %s: ни один из %d серверов не ответил\n", host, len(results))
		return "", nil
	}
	good := 0
	for _, r := range results {
		if r.OK {
			good++
		}
	}
	fmt.Fprintf(s.stdout, "vpn-sense: %s: перебор: %d из %d серверов отвечают, лучший %s\n", host, good, len(results), tag)
	return tag, nil
}

// readPins reads the pins file for a backup; a missing file backs up nothing.
func readPins(path string) (data []byte, ok bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	return data, true
}

// restorePins puts the pins file back after a rejected config: the file must
// agree with the section about what the router runs.
func restorePins(path string, backup []byte, existed bool) error {
	if !existed {
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	return os.WriteFile(path, backup, 0o644)
}

// candidates merges the watch file and the journal into the domains of this
// tick: watch first (explicit intent), then the journal by hits. Domains the
// hosts list already covers, flipped ones, private names, and domains that
// answered directly recently are not candidates.
func candidates(manual []string, watch []candidate, journal map[string]int, st *State, max int, now time.Time) []candidate {
	seen := map[string]bool{}
	admit := func(host string) bool {
		host = normalHost(host)
		if host == "" || seen[host] || private(host) {
			return false
		}
		// Журнал пропускает любой хост без ":[] " внутри; к делу идут только
		// те, что hosts.Classify примет за домен, — иначе мусор навсегда
		// съедал бы слот пробы и валил бы флип всей пачки.
		if doms, _, err := hosts.Classify([]string{host}); err != nil || len(doms) == 0 {
			return false
		}
		if hosts.Covers(manual, host) {
			return false
		}
		e := st.Domains[host]
		if e != nil && e.Flipped {
			return false
		}
		// Поддомен уже перевернутого домена не кандидат: секция и так гоняет
		// его через VPN, а дубль www.* только разрастает hosts.
		if hosts.Covers(st.flipped(), host) {
			return false
		}
		cooldown := HealthyCooldown
		switch {
		case e != nil && e.Verdict == verdictSilent:
			cooldown = SilentCooldown
		case e != nil && e.Verdict == verdictTimeout:
			cooldown = TimeoutCooldown
		}
		if e.cooling(now, cooldown) {
			return false
		}
		return true
	}

	var out []candidate
	for _, c := range watch {
		if len(out) >= max {
			break // watch важнее журнала, но бюджет проб один на прогон
		}
		c.host = normalHost(c.host) // watch-файл читают люди: регистр и точка на совести пишущего
		if admit(c.host) {
			seen[c.host] = true
			out = append(out, c)
		}
	}
	type logged struct {
		host string
		hits int
	}
	var js []logged
	for host, hits := range journal {
		if hits >= MinHits && admit(host) {
			js = append(js, logged{host, hits})
		}
	}
	sort.Slice(js, func(i, j int) bool {
		if js[i].hits != js[j].hits {
			return js[i].hits > js[j].hits
		}
		return js[i].host < js[j].host
	})
	for _, c := range js {
		if len(out) >= max {
			break
		}
		seen[c.host] = true
		out = append(out, candidate{host: c.host, hits: c.hits})
	}
	return out
}

// readWatch returns the watch candidates and the entries it skipped. An
// entry is either a bare domain (probed at its https root) or a full URL —
// for CDN hosts whose root answers 403 on every path while the restriction
// sits in the artifact path. A URL flips its host. A missing file is not an
// error: watch is optional.
func readWatch(path string) (watch []candidate, skipped []string, err error) {
	f, err := openOptional(path)
	if err != nil || f == nil {
		return nil, nil, err
	}
	defer f.Close()
	entries, err := hosts.Parse(f)
	if err != nil {
		return nil, nil, fmt.Errorf("cannot read %s: %w", path, err)
	}
	for _, raw := range entries {
		if host, ok := watchURLHost(raw); ok {
			watch = append(watch, candidate{host: host, url: raw, hits: -1})
			continue
		}
		e := strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(raw, "*."), "."))
		d, ips, cerr := hosts.Classify([]string{e})
		switch {
		case cerr != nil:
			skipped = append(skipped, raw)
		case len(ips) > 0:
			skipped = append(skipped, e+" (IP — sense проверяет только домены)")
		default:
			for _, host := range d {
				watch = append(watch, candidate{host: host, hits: -1})
			}
		}
	}
	sort.Slice(watch, func(i, j int) bool { return watch[i].host < watch[j].host })
	return watch, skipped, nil
}

// watchURLHost accepts a full http(s) URL as a watch entry and returns its
// host, if the host is a plain domain the hosts list can carry.
func watchURLHost(raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return "", false
	}
	host := normalHost(u.Hostname())
	if host == "" {
		return "", false
	}
	if d, _, err := hosts.Classify([]string{host}); err != nil || len(d) == 0 {
		return "", false
	}
	return host, true
}

// openOptional opens a live file that may legitimately be absent.
func openOptional(path string) (*os.File, error) {
	file, err := os.Open(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("cannot read %s: %w", path, err)
	}
	return file, nil
}

// probeURL is the request both probes make: the plain https origin of the
// host, redirects not followed. Tests re-point it at a local origin.
var probeURL = func(host string) string { return "https://" + host + "/" }

// reachable accepts any answer the web stack of the host produced: a 3xx or
// even a 403 from the origin itself proves TLS got through, a block page or a
// reset does not.
func reachable(status int) bool { return status < 400 }

// routerAnswered reports evidence from the VPN path: the destination
// answered with an accepted status AND moved its body. A 200 whose body
// stalled is the quiet kind of restriction, not evidence.
func routerAnswered(e probe.E2E) bool { return e.OK && !e.Throttled() }

// restrictedAnswer reports a restricted direct path: no answer, a rejected
// one, or an honest 200 with a stalled body.
func restrictedAnswer(e probe.E2E) bool {
	return e.Err != nil || e.Status >= 400 || e.Throttled()
}

// countWatch counts the candidates that came from the watch file.
func countWatch(cands []candidate) int {
	n := 0
	for _, c := range cands {
		if c.hits < 0 {
			n++
		}
	}
	return n
}
