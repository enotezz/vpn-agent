// Package selector picks the server the router is pinned to. Code ranks the
// servers by fresh measurements; Jev (TypeSafe AI) chooses among the best of
// them by the user's priorities; code decides whether that warrants a restart.
package selector

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/domainpin"
	"vpn-agent/internal/hosts"
	"vpn-agent/internal/jev"
	"vpn-agent/internal/outbound"
	"vpn-agent/internal/pin"
	"vpn-agent/internal/probe"
	"vpn-agent/internal/router"
	"vpn-agent/internal/slice"
	"vpn-agent/internal/xrayconfig"
)

// DefaultPolicy is what Jev is asked to optimise for; select-policy in the
// live directory replaces it.
const DefaultPolicy = "Stable video streaming (YouTube) and Discord/Telegram are the main workloads. Reliability and stability matter more than the last few milliseconds of latency."

const instructions = "Which of these VPN servers should be the single active server? They are already the fastest by measurement; weigh the priorities of the state against each server's country, transport, connect failures and history, and prefer a clean history over a few milliseconds. A currently active server whose end_to_end check failed is a poor choice."

const (
	connectSamples = 3
	connectTimeout = 3 * time.Second
	connectWorkers = 16

	e2eAttempts = 2
	e2eTimeout  = 6 * time.Second

	// e2ePriorTicks is the history every server starts with: one failure in
	// this many pinned ticks. A server never pinned ranks as that prior, a
	// long clean record beats it, and one failure is forgotten as the record
	// grows.
	e2ePriorTicks = 50

	// outOfListTicks is how many ticks in a row a healthy pin must stay outside
	// the shortlist before it is replaced: a latency spike on one tick is no
	// reason to drop the router's connections.
	outOfListTicks = 3

	keptLeading = 5
)

// shortlistSize is how many of the best-measured servers Jev chooses among.
// Asked about the whole list, Jev spreads its answer over the many
// indistinguishable servers and names a different leader on every call.
var shortlistSize = 8

// The two ends of the Jev call; tests re-point them at a local server, and a
// sandbox names its own endpoint in the environment.
var (
	routerProxy = appdir.RouterHTTPProxyURL()
	jevBaseURL  = sandboxBaseURL()
)

// sandboxBaseURL is the Jev endpoint a sandbox named (VPN_SLICE_JEV_URL,
// appdir.SandboxValue), DefaultBaseURL outside a sandbox.
func sandboxBaseURL() string {
	if base, ok := appdir.SandboxValue("VPN_SLICE_JEV_URL"); ok {
		return base
	}
	return jev.DefaultBaseURL
}

// Options are the user's knobs of Run.
type Options struct {
	// DryRun asks Jev and prints the decision but changes nothing.
	DryRun bool
}

// Reported wraps an error run has already printed with its context; the
// command prints nothing for it, so the log does not carry the line twice.
type Reported struct{ Err error }

func (e *Reported) Error() string { return e.Err.Error() }
func (e *Reported) Unwrap() error { return e.Err }

type chooser interface {
	Choose(ctx context.Context, state any, instructions string, criteria map[string]any) (jev.Choice, error)
}

// deps are the effects of run; tests replace them.
type deps struct {
	jev       chooser
	connect   func([]outbound.Server) map[string]probe.TCP
	e2e       func() probe.E2E
	up        func() bool
	outOfDate func(*appdir.Paths) (bool, error)
	apply     func(*appdir.Paths, io.Writer, io.Writer) error
	capture   func(*appdir.Paths, io.Writer)
}

// Run measures the servers, asks Jev and applies the decision. The caller
// holds the lock of paths.
func Run(paths *appdir.Paths, o Options, stdout, stderr io.Writer) error {
	key, err := apiKey(paths)
	if err != nil {
		return err
	}
	// api.jev.example.com answers 451 outside its regions, and a launchd agent has
	// no shell proxy settings: the call goes through the router like any other
	// host of the list. The router is up by the time the call is made.
	proxy, err := url.Parse(routerProxy)
	if err != nil {
		return err
	}
	target, accept := e2eTarget(paths)
	return run(paths, o, &deps{
		jev: &jev.Client{
			BaseURL: jevBaseURL, APIKey: key,
			HTTP: &http.Client{Timeout: jev.Timeout, Transport: &http.Transport{Proxy: http.ProxyURL(proxy)}},
		},
		connect: func(servers []outbound.Server) map[string]probe.TCP {
			return probe.ConnectAll(servers, connectSamples, connectTimeout, connectWorkers)
		},
		e2e: func() probe.E2E {
			if accept == nil {
				// No listed host to request through the tunnel: no evidence either way.
				return probe.E2E{Skipped: true}
			}
			// Two tries: a request that races the router's own start-up is no evidence.
			var r probe.E2E
			for range e2eAttempts {
				if r = probe.ThroughRouter(routerProxy, target, e2eTimeout, accept); r.OK {
					break
				}
			}
			return r
		},
		up:        router.Up,
		outOfDate: slice.OutOfDate,
		apply: func(p *appdir.Paths, so, se io.Writer) error {
			return slice.Apply(p, slice.Options{}, so, se)
		},
		capture: slice.SyncCapture,
	}, stdout, stderr)
}

// e2eTarget is what the end-to-end probe requests through the router: the
// observatory's URL while its host is routed via VPN, otherwise the first
// listed domain, since any answer proves the tunnel and a dead one gives none.
// A domain with a pin of its own rides that pin's server, so it is no
// evidence about the pinned server and is left out — a pin the config would
// not carry (a tag gone from the list) does not count. Without a listed
// domain there is nothing to probe and accept is nil.
func e2eTarget(paths *appdir.Paths) (target string, accept func(status int) bool) {
	entries, err := hosts.Read(paths.Hosts)
	if err != nil {
		return "", nil
	}
	domains, _, _ := hosts.Classify(entries)
	servers, err := outbound.Load(paths.Servers)
	if err != nil {
		return "", nil
	}
	pins, _ := domainpin.Load(paths.DomainPins) // unreadable: slice reports it, the probe just does not know what to leave out
	routed, _ := pins.Routed(servers)
	pinned := slices.Sorted(maps.Keys(routed))
	shared := slices.DeleteFunc(slices.Clone(domains), func(d string) bool { return hosts.Covers(pinned, d) })
	switch {
	case hosts.Covers(shared, "www.youtube.com") && !hosts.Covers(pinned, "www.youtube.com"):
		return xrayconfig.ObservatoryURL, func(status int) bool { return status == http.StatusNoContent }
	case len(shared) > 0:
		return "https://" + shared[0] + "/", func(int) bool { return true }
	}
	return "", nil
}

func run(paths *appdir.Paths, o Options, d *deps, stdout, stderr io.Writer) error {
	state, err := pin.Load(paths.Pin)
	if err != nil {
		fmt.Fprintf(stderr, "vpn-select: %v, начинаем без закрепления\n", err)
	}
	servers, err := outbound.Load(paths.Servers)
	if err != nil {
		return err
	}
	// Servers that left the list, or were renumbered onto another one, are forgotten.
	state.PruneHistory(servers)
	if !d.up() {
		fmt.Fprintln(stdout, "vpn-select: роутер не запущен, такт пропущен")
		return nil
	}
	// The router runs the config the files build before anything is measured
	// through it. A pin saved for an Apply that never ran — the process died
	// between the two — would read as healthy on every later tick, measured
	// through the server the router still runs.
	stale, err := d.outOfDate(paths)
	if err != nil {
		return err
	}
	if stale && o.DryRun {
		fmt.Fprintln(stdout, "vpn-select: "+prefix(o.DryRun)+"config.json не соответствует файлам живого каталога, применил бы его")
	} else if stale {
		fmt.Fprintln(stdout, "vpn-select: config.json не соответствует файлам живого каталога, применяю")
		if err := d.apply(paths, stdout, stderr); err != nil {
			fmt.Fprintf(stderr, "vpn-select: config.json не соответствует файлам живого каталога, применить не вышло: %v\n", err)
			return &Reported{Err: err}
		}
	}
	// pf forgets its rules at a reboot, and the anchor is the only way RTC
	// packets reach the router: it is back before anything else, without a
	// restart when the loaded rule is already the right one.
	if !o.DryRun {
		d.capture(paths, stderr)
	}
	metrics := d.connect(servers)

	cur := state.Target(servers)
	if state.Tag != "" && cur == "" {
		fmt.Fprintf(stderr, "vpn-select: закреплённый сервер %s исчез из списка\n", state.Tag)
	}
	var e2e probe.E2E
	healthy := false
	if cur != "" {
		e2e = d.e2e()
		// A skipped probe is no evidence either way: the handshake alone decides.
		healthy = metrics[cur].Alive() && (e2e.OK || e2e.Skipped)
		if !e2e.Skipped {
			state.Observe(outbound.ByTag(servers, cur), e2e.OK, e2e.MS)
		}
	}
	for _, s := range servers {
		if t := metrics[s.Tag()]; t.Alive() {
			state.ObserveTCP(s, t.Avg)
		}
	}

	noCandidates := "vpn-select: " + prefix(o.DryRun) + "живых кандидатов нет, без изменений"
	best := shortlist(servers, metrics, state)
	if len(best) == 0 {
		fmt.Fprintln(stdout, noCandidates)
		return save(state, paths, o.DryRun)
	}

	// What to do with the current pin, before Jev has a say. A healthy pin
	// inside the shortlist stays: Jev's preference among equals is noise.
	inList := cur != "" && healthy && outbound.HasTag(best, cur)
	replace, why := false, ""
	switch {
	case cur == "":
		replace, why = true, "выбор Jev"
	case !healthy:
		replace, why = true, "текущий нездоров"
	case inList:
		state.OutOfList = 0
		why = "в шорт-листе"
	default:
		state.OutOfList++
		if state.OutOfList >= outOfListTicks {
			replace = true
			why = fmt.Sprintf("вне шорт-листа %d тиков подряд", state.OutOfList)
		} else {
			why = fmt.Sprintf("вне шорт-листа %d тиков из %d", state.OutOfList, outOfListTicks)
		}
	}
	if !replace && !o.DryRun {
		fmt.Fprintf(stdout, "vpn-select: %s сохранён (%s)\n", cur, why)
		return save(state, paths, false)
	}

	// The current server never competes for its own replacement while it is
	// unhealthy; otherwise it is offered so that its standing shows.
	unhealthy := cur != "" && !healthy
	options := best
	if unhealthy {
		options = without(best, cur)
	}
	if len(options) == 0 {
		fmt.Fprintln(stdout, noCandidates)
		return save(state, paths, o.DryRun)
	}

	policy, err := policy(paths)
	if err != nil {
		return err
	}
	choice, err := d.jev.Choose(context.Background(), buildState(cur, e2e, policy), instructions, buildCriteria(options, metrics, state))
	if err == nil && !outbound.HasTag(options, choice.Choice) {
		err = fmt.Errorf("Jev выбрал %q вне предложенных вариантов", choice.Choice)
	}
	if err != nil {
		if replace && unhealthy && !o.DryRun {
			// Nothing vouches for the current server any more: back to leastPing
			// over the whole list. The pin file is put back if the router
			// cannot be switched, so disk and router keep agreeing.
			before, terr := appdir.Take(paths.Pin)
			if terr != nil {
				return terr
			}
			state.Unpin()
			if err := save(state, paths, false); err != nil {
				return err
			}
			if aerr := d.apply(paths, stdout, stderr); aerr != nil {
				if restore := before.Restore(); restore != nil {
					return errors.Join(aerr, restore)
				}
				fmt.Fprintf(stderr, "vpn-select: %s нездоров, Jev недоступен (%v), снять закрепление не вышло: %v\n", cur, err, aerr)
				return &Reported{Err: aerr}
			}
			fmt.Fprintf(stderr, "vpn-select: %s нездоров и Jev недоступен, закрепление снято (leastPing): %v\n", cur, err)
			return &Reported{Err: err}
		}
		// The tick's observations still count: the smoothed timings and the
		// out-of-list counter move on.
		if saveErr := save(state, paths, o.DryRun); saveErr != nil {
			return saveErr
		}
		fmt.Fprintf(stderr, "vpn-select: Jev недоступен, без изменений: %v\n", err)
		return &Reported{Err: err}
	}

	if o.DryRun {
		fmt.Fprintf(stdout, "vpn-select: распределение: %s\n", top(choice.Probabilities, keptLeading))
	}
	if !replace {
		fmt.Fprintf(stdout, "vpn-select: %s%s сохранён (%s)\n", prefix(o.DryRun), cur, why)
		return save(state, paths, o.DryRun)
	}
	if o.DryRun {
		from := cur
		if from == "" {
			from = "leastPing"
		}
		fmt.Fprintf(stdout, "vpn-select: dry run: %s -> %s (%s, p %.2f)\n", from, choice.Choice, why, choice.Probabilities[choice.Choice])
		return nil
	}
	return pinAndApply(paths, state, servers, choice, cur, why, d, stdout, stderr)
}

// pinAndApply records the new pin and switches the router to it. The pin
// goes to disk first — Apply builds from the file — and is put back as it
// was when Apply fails: a pin on disk that the router does not run would
// read as healthy on every later tick and never be applied.
func pinAndApply(paths *appdir.Paths, state *pin.State, servers []outbound.Server, choice jev.Choice, from, why string, d *deps, stdout, stderr io.Writer) error {
	before, err := appdir.Take(paths.Pin)
	if err != nil {
		return err
	}
	state.Pin(choice.Choice, outbound.Identity(outbound.ByTag(servers, choice.Choice)), choice.Confidence, leading(choice.Probabilities, keptLeading))
	if err := state.Save(paths.Pin); err != nil {
		return err
	}
	if err := d.apply(paths, stdout, stderr); err != nil {
		if restore := before.Restore(); restore != nil {
			return errors.Join(err, restore)
		}
		fmt.Fprintf(stderr, "vpn-select: %s не применён, прежнее закрепление возвращено: %v\n", choice.Choice, err)
		return &Reported{Err: err}
	}
	if from == "" {
		from = "leastPing"
	}
	pick := choice.Probabilities[choice.Choice]
	fmt.Fprintf(stdout, "vpn-select: %s -> %s (%s, p %.2f)\n", from, choice.Choice, why, pick)
	return nil
}

// shortlist returns the reachable servers, best measured first: no connect
// failures this tick, then the lowest smoothed handshake time. Latency leads
// on purpose: a failure history that outranked it would pin a clean server
// forever and ban one that blipped once. The end-to-end failure rate and the
// peak time only break ties; whether a history of failures outweighs a few
// milliseconds is Jev's call, which is what the criteria carry the history for.
func shortlist(servers []outbound.Server, metrics map[string]probe.TCP, state *pin.State) []outbound.Server {
	best := slices.DeleteFunc(slices.Clone(servers), func(s outbound.Server) bool { return !metrics[s.Tag()].Alive() })
	slices.SortStableFunc(best, func(a, b outbound.Server) int {
		ta, tb := metrics[a.Tag()], metrics[b.Tag()]
		return cmp.Or(
			cmp.Compare(ta.Failures, tb.Failures),
			cmp.Compare(tcpAvg(state, a.Tag()), tcpAvg(state, b.Tag())),
			cmp.Compare(e2eRate(state, a.Tag()), e2eRate(state, b.Tag())),
			cmp.Compare(ta.Max, tb.Max),
		)
	})
	return best[:min(shortlistSize, len(best))]
}

// e2eRate is end-to-end failures per pinned tick with the prior of
// e2ePriorTicks folded in, so that an unknown server sits between a long clean
// record and a spotty one.
func e2eRate(state *pin.State, tag string) float64 {
	h := state.History[tag]
	if h == nil {
		return 1.0 / e2ePriorTicks
	}
	return float64(h.E2EFailures+1) / float64(h.PinnedRuns+e2ePriorTicks)
}

// tcpAvg is the smoothed handshake time of a server, 0 before the first tick.
func tcpAvg(state *pin.State, tag string) float64 {
	if h := state.History[tag]; h != nil {
		return h.TCPMSAvg
	}
	return 0
}

func without(servers []outbound.Server, tag string) []outbound.Server {
	return slices.DeleteFunc(slices.Clone(servers), func(s outbound.Server) bool { return s.Tag() == tag })
}

func save(state *pin.State, paths *appdir.Paths, dryRun bool) error {
	if dryRun {
		return nil
	}
	return state.Save(paths.Pin)
}

func prefix(dryRun bool) string {
	if dryRun {
		return "dry run: "
	}
	return ""
}

// apiKey comes from the environment first, then from the live directory: a
// launchd agent has no shell environment.
func apiKey(paths *appdir.Paths) (string, error) {
	if key := strings.TrimSpace(os.Getenv("TYPESAFE_API_KEY")); key != "" {
		return key, nil
	}
	data, err := os.ReadFile(paths.APIKey)
	if err == nil {
		if key := strings.TrimSpace(string(data)); key != "" {
			return key, nil
		}
	}
	return "", fmt.Errorf("нет ключа TypeSafe AI: задайте TYPESAFE_API_KEY или создайте %s", paths.APIKey)
}

// policy is the user's select-policy, DefaultPolicy without one.
func policy(paths *appdir.Paths) (string, error) {
	data, err := os.ReadFile(paths.Policy)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return DefaultPolicy, nil
		}
		return "", err
	}
	if s := strings.TrimSpace(string(data)); s != "" {
		return s, nil
	}
	return DefaultPolicy, nil
}

// knownTransport and knownSecurity are the transport names xray documents;
// a provider value outside them reaches Jev as "other".
var (
	knownTransport = []string{"tcp", "kcp", "ws", "http", "grpc", "quic", "httpupgrade", "xhttp", "splithttp"}
	knownSecurity  = []string{"none", "tls", "reality", "xtls"}
)

func known(value string, allowed []string) string {
	value = strings.ToLower(value)
	if slices.Contains(allowed, value) {
		return value
	}
	return "other"
}

// buildState is the context Jev weighs the options against: the user's own
// select-policy text, the pinned tag, and numbers. No addresses, no
// credentials.
func buildState(cur string, e2e probe.E2E, policy string) map[string]any {
	s := map[string]any{
		"priorities": policy,
		"metrics": map[string]any{
			"tcp_ms":           "time of the TCP handshake to the server endpoint, measured now; lower and more even is better",
			"connect_failures": "failed handshakes out of connect_samples",
			"history":          "observations from earlier ticks while the server was the active one; e2e_failures counts ticks whose real request through it failed",
		},
	}
	if cur != "" {
		endToEnd := "failed"
		if e2e.Skipped {
			endToEnd = "not checked"
		} else if e2e.OK {
			endToEnd = fmt.Sprintf("ok, %.0f ms", e2e.MS)
		}
		s["current"] = map[string]any{"tag": cur, "end_to_end": endToEnd}
	}
	return s
}

// buildCriteria describes every option by tag, country, a transport and a
// security name off the known lists, and measurements. Nothing a provider
// wrote gets through as it is.
func buildCriteria(options []outbound.Server, metrics map[string]probe.TCP, state *pin.State) map[string]any {
	c := make(map[string]any, len(options))
	for _, s := range options {
		tag := s.Tag()
		t := metrics[tag]
		h := state.History[tag]
		if h == nil {
			h = &pin.Stats{}
		}
		c[tag] = map[string]any{
			"country":          outbound.Country(tag),
			"transport":        known(s.Network(), knownTransport),
			"security":         known(s.Security(), knownSecurity),
			"mux":              s.MuxEnabled(),
			"tcp_ms":           map[string]any{"min": t.Min, "avg": t.Avg, "max": t.Max},
			"tcp_ms_smoothed":  h.TCPMSAvg,
			"connect_failures": t.Failures,
			"connect_samples":  t.Samples + t.Failures,
			"history":          map[string]any{"active_runs": h.PinnedRuns, "e2e_failures": h.E2EFailures, "e2e_ms_avg": h.E2EMSAvg},
		}
	}
	return c
}

// leading keeps the n most probable options.
func leading(probabilities map[string]float64, n int) map[string]float64 {
	kept := map[string]float64{}
	for _, tag := range ranked(probabilities)[:min(n, len(probabilities))] {
		kept[tag] = probabilities[tag]
	}
	return kept
}

// top renders the n most probable options for the log.
func top(probabilities map[string]float64, n int) string {
	parts := []string{}
	for _, tag := range ranked(probabilities)[:min(n, len(probabilities))] {
		parts = append(parts, fmt.Sprintf("%s %.2f", tag, probabilities[tag]))
	}
	return strings.Join(parts, ", ")
}

// ranked lists the options, most probable first.
func ranked(probabilities map[string]float64) []string {
	return slices.SortedFunc(maps.Keys(probabilities), func(a, b string) int {
		return cmp.Compare(probabilities[b], probabilities[a])
	})
}
