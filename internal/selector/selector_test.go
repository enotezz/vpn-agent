package selector

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/config"
	"vpn-agent/internal/jev"
	"vpn-agent/internal/outbound"
	"vpn-agent/internal/pin"
	"vpn-agent/internal/probe"
	"vpn-agent/internal/slice"
)

type fakeJev struct {
	answer   jev.Choice
	err      error
	calls    int
	state    any
	criteria map[string]any
}

func (f *fakeJev) Choose(_ context.Context, state any, _ string, criteria map[string]any) (jev.Choice, error) {
	f.calls++
	f.state, f.criteria = state, criteria
	return f.answer, f.err
}

type fixture struct {
	t        *testing.T
	paths    *appdir.Paths
	jev      *fakeJev
	deps     *deps
	e2e      probe.E2E
	metrics  map[string]probe.TCP // what the connect probe reports, by tag
	routerUp bool

	connects, e2eCalls, applies int
	captures                    int
	applyErr                    error
	stale                       bool // the live config is not what the files build
}

// testObservatory and testJevURL are the placeholder links the tests build
// and probe with: the real ones live in the live observatory-url and jev-url
// files, never in git.
const (
	testObservatory = "https://observatory.example.com/generate_204"
	testJevURL      = "https://jev.example.com"
)

const threeServers = `[
 {"tag":"sova-de","protocol":"vless","settings":{"vnext":[{"address":"de.example","port":443,"users":[{"id":"secret-de"}]}]},"streamSettings":{"network":"tcp","security":"tls"}},
 {"tag":"sova-nl","protocol":"vless","settings":{"vnext":[{"address":"nl.example","port":443,"users":[{"id":"secret-nl"}]}]},"streamSettings":{"network":"grpc","security":"reality"},"mux":{"enabled":true}},
 {"tag":"sova-fr","protocol":"vless","settings":{"vnext":[{"address":"fr.example","port":443,"users":[{"id":"secret-fr"}]}]},"streamSettings":{"network":"ws","security":"tls"}}
]`

var (
	fast    = probe.TCP{Samples: 3, Min: 38.2, Avg: 41.7, Max: 47}
	slower  = probe.TCP{Samples: 3, Min: 58, Avg: 61.5, Max: 70}
	unreach = probe.TCP{Failures: 3}
)

// newFixture sets up sova-de (fast), sova-nl (slower) and sova-fr (dead), with
// a shortlist that holds both reachable servers.
func newFixture(t *testing.T, pinned string) *fixture {
	t.Helper()
	t.Setenv("VPN_SLICE_HOME", t.TempDir())
	t.Setenv("TYPESAFE_API_KEY", "")
	t.Cleanup(config.Override("selector.shortlist_size = 2\npin.tcp_smoothing = 1")) // every tick's measurements rank at once

	paths, err := appdir.New()
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(paths.Servers, []byte(threeServers), 0o600)
	os.WriteFile(paths.Observatory, []byte(testObservatory+"\n"), 0o600)
	if pinned != "" {
		(&pin.State{Tag: pinned, History: map[string]*pin.Stats{}}).Save(paths.Pin)
	}
	f := &fixture{
		t:        t,
		paths:    paths,
		e2e:      probe.E2E{OK: true, Status: 204, MS: 412.3},
		metrics:  map[string]probe.TCP{"sova-de": fast, "sova-nl": slower, "sova-fr": unreach},
		routerUp: true,
	}
	f.jev = &fakeJev{answer: jev.Choice{
		Choice: "sova-de", Confidence: 0.6,
		Probabilities: map[string]float64{"sova-de": 0.5, "sova-nl": 0.3},
	}}
	f.deps = &deps{
		jev: f.jev,
		connect: func(servers []outbound.Server) map[string]probe.TCP {
			f.connects++
			m := map[string]probe.TCP{}
			for _, s := range servers {
				m[s.Tag()] = f.metrics[s.Tag()]
			}
			return m
		},
		e2e:       func() probe.E2E { f.e2eCalls++; return f.e2e },
		up:        func() bool { return f.routerUp },
		outOfDate: func(*appdir.Paths) (bool, error) { return f.stale, nil },
		apply:     func(_ *appdir.Paths, _, _ io.Writer) error { f.applies++; return f.applyErr },
		capture:   func(*appdir.Paths, io.Writer) { f.captures++ },
	}
	return f
}

func (f *fixture) run(t *testing.T, o Options) (out, errOut string, err error) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	err = run(f.paths, o, f.deps, &stdout, &stderr)
	return stdout.String(), stderr.String(), err
}

func TestTickRestoresTheCapture(t *testing.T) {
	// pf забывает правила на перезагрузке: такт возвращает их до замеров,
	// dry run ничего не трогает, без роутера трогать нечего.
	f := newFixture(t, "sova-de")
	if _, _, err := f.run(t, Options{DryRun: true}); err != nil {
		t.Fatal(err)
	}
	if f.captures != 0 {
		t.Errorf("a dry run synced the capture %d times, want 0", f.captures)
	}
	if _, _, err := f.run(t, Options{}); err != nil {
		t.Fatal(err)
	}
	if f.captures != 1 {
		t.Errorf("a tick synced the capture %d times, want 1", f.captures)
	}
	f.routerUp = false
	if _, _, err := f.run(t, Options{}); err != nil {
		t.Fatal(err)
	}
	if f.captures != 1 {
		t.Errorf("without the router the capture was synced %d times, want 1", f.captures)
	}
}

// ticks runs the selector n times for real and returns the last output.
func (f *fixture) ticks(t *testing.T, n int) string {
	t.Helper()
	out := ""
	for range n {
		var err error
		if out, _, err = f.run(t, Options{}); err != nil {
			t.Fatalf("tick: %v", err)
		}
	}
	return out
}

func (f *fixture) state(t *testing.T) *pin.State {
	t.Helper()
	st, err := pin.Load(f.paths.Pin)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// offered returns the tags Jev was asked about.
func (f *fixture) offered() []string {
	tags := []string{}
	for tag := range f.jev.criteria {
		tags = append(tags, tag)
	}
	slices.Sort(tags)
	return tags
}

// second demotes sova-de below sova-nl and shrinks the shortlist to one, so
// the pinned sova-de finds itself outside it.
func (f *fixture) second() {
	f.t.Cleanup(config.Override("selector.shortlist_size = 1"))
	f.metrics["sova-de"], f.metrics["sova-nl"] = slower, fast
}

func TestFirstPinGoesToJev(t *testing.T) {
	f := newFixture(t, "")

	out, _, err := f.run(t, Options{})
	if err != nil || f.applies != 1 {
		t.Fatalf("out = %q, err = %v, applied %d", out, err, f.applies)
	}
	if want := "vpn-select: leastPing -> sova-de (выбор Jev, p 0.50)\n"; out != want {
		t.Errorf("stdout = %q, want %q", out, want)
	}
	st := f.state(t)
	if st.Tag != "sova-de" || st.Confidence != 0.6 || st.Since == "" || st.Probabilities["sova-nl"] != 0.3 {
		t.Errorf("state = %+v", st)
	}
	// Jev saw the two reachable servers, not the dead one.
	if got := f.offered(); !reflect.DeepEqual(got, []string{"sova-de", "sova-nl"}) {
		t.Errorf("offered %v", got)
	}
	if h := st.History["sova-de"]; h != nil && h.PinnedRuns != 0 {
		t.Errorf("a new pin already has a history: %+v", h)
	}
}

func TestARouterLeftOnAnOldConfigIsReappliedBeforeProbing(t *testing.T) {
	// A pin saved for an Apply that never ran (the process died between the
	// two) must not read as healthy tick after tick, measured through the
	// server the router still runs: the config is applied before the probe.
	f := newFixture(t, "sova-de")
	f.stale = true
	var e2eAtApply = -1
	f.deps.apply = func(_ *appdir.Paths, _, _ io.Writer) error {
		f.applies++
		e2eAtApply = f.e2eCalls
		return f.applyErr
	}
	out, _, err := f.run(t, Options{})
	if err != nil || f.applies != 1 || e2eAtApply != 0 {
		t.Fatalf("out = %q, err = %v, applied %d with %d probes before it; want the out-of-date config applied before the first probe", out, err, f.applies, e2eAtApply)
	}
	if want := "vpn-select: config.json не соответствует файлам живого каталога, применяю\nvpn-select: sova-de сохранён (в шорт-листе)\n"; out != want {
		t.Errorf("stdout = %q, want %q", out, want)
	}
	// The router on the config the files build: nothing is applied again.
	f.stale = false
	if out, _, _ = f.run(t, Options{}); f.applies != 1 || strings.Contains(out, "применяю") {
		t.Errorf("applied %d times, stdout = %q; want no second Apply", f.applies, out)
	}
	// --dry-run reports and changes nothing.
	f.stale = true
	if out, _, _ = f.run(t, Options{DryRun: true}); f.applies != 1 || !strings.Contains(out, "vpn-select: dry run: config.json не соответствует файлам живого каталога, применил бы его\n") {
		t.Errorf("dry run applied %d times, stdout = %q; want the report only", f.applies, out)
	}
	// An Apply that fails is the tick's error: nothing is measured through a
	// router that runs another config.
	f.applyErr = slice.ErrNotApplied
	f.e2eCalls = 0
	_, errOut, err := f.run(t, Options{})
	if !errors.Is(err, slice.ErrNotApplied) || f.e2eCalls != 0 || !strings.Contains(errOut, "применить не вышло") {
		t.Errorf("err = %v, probes %d, stderr = %q; want the Apply error before any probe", err, f.e2eCalls, errOut)
	}
}

func TestHealthyPinInsideShortlistIsKeptWithoutAskingJev(t *testing.T) {
	f := newFixture(t, "sova-de")
	f.jev.answer = jev.Choice{Choice: "sova-nl", Confidence: 0.99, Probabilities: map[string]float64{"sova-nl": 0.99, "sova-de": 0.01}}

	out, _, err := f.run(t, Options{})
	if want := "vpn-select: sova-de сохранён (в шорт-листе)\n"; err != nil || out != want || f.applies != 0 || f.jev.calls != 0 {
		t.Fatalf("out = %q, err = %v, applied %d, jev asked %d; want the pin kept without a second opinion", out, err, f.applies, f.jev.calls)
	}
	st := f.state(t)
	h := st.History["sova-de"]
	if st.Tag != "sova-de" || h == nil || h.PinnedRuns != 1 || h.E2EFailures != 0 || h.E2EMSAvg != 412.3 {
		t.Errorf("state = %+v, history = %+v", st, h)
	}
}

func TestAHealthyPinOutsideTheShortlistIsKeptForGood(t *testing.T) {
	// Только отказ двигает здоровый pin: вне шорт-листа он остаётся сколько
	// угодно тиков, и Jev о нём не спрашивают.
	f := newFixture(t, "sova-de")
	f.jev.answer = jev.Choice{Choice: "sova-nl", Confidence: 0.7, Probabilities: map[string]float64{"sova-nl": 0.7, "sova-de": 0.3}}
	f.second()

	for tick := 1; tick <= 5; tick++ {
		out, _, err := f.run(t, Options{})
		if want := "vpn-select: sova-de сохранён (здоров, вне шорт-листа)\n"; err != nil || out != want || f.applies != 0 || f.jev.calls != 0 {
			t.Fatalf("tick %d: out = %q, err = %v, applied %d, jev asked %d", tick, out, err, f.applies, f.jev.calls)
		}
	}
	// The rehearsal says the same and asks nobody either.
	out, _, err := f.run(t, Options{DryRun: true})
	if want := "vpn-select: dry run: sova-de сохранён (здоров, вне шорт-листа)\n"; err != nil || out != want || f.jev.calls != 0 {
		t.Fatalf("dry run: out = %q, err = %v, jev asked %d", out, err, f.jev.calls)
	}
	// A measured failure moves it at once, from wherever it stands.
	f.e2e = probe.E2E{OK: false}
	if out, _, _ := f.run(t, Options{}); f.applies != 1 || f.jev.calls != 1 || !strings.Contains(out, "sova-de -> sova-nl (текущий нездоров, p 0.70)") {
		t.Fatalf("after the failure: out = %q, applied %d, jev asked %d", out, f.applies, f.jev.calls)
	}
	if got := f.offered(); !reflect.DeepEqual(got, []string{"sova-nl"}) {
		t.Errorf("offered %v, want the shortlist without the failed current server", got)
	}
	if st := f.state(t); st.Tag != "sova-nl" || st.Confidence != 0.7 {
		t.Errorf("state = %+v", st)
	}
}

func TestUnhealthyPinIsReplacedAtOnce(t *testing.T) {
	f := newFixture(t, "sova-de")
	f.e2e = probe.E2E{OK: false, Status: 502, MS: 900}
	f.jev.answer = jev.Choice{Choice: "sova-nl", Probabilities: map[string]float64{"sova-nl": 0.35}}

	out, _, err := f.run(t, Options{})
	if want := "vpn-select: sova-de -> sova-nl (текущий нездоров, p 0.35)\n"; err != nil || out != want || f.applies != 1 {
		t.Fatalf("out = %q, err = %v, applied %d", out, err, f.applies)
	}
	if got := f.offered(); !reflect.DeepEqual(got, []string{"sova-nl"}) {
		t.Errorf("the unhealthy current server was offered again: %v", got)
	}
	if h := f.state(t).History["sova-de"]; h.PinnedRuns != 1 || h.E2EFailures != 1 || h.E2EMSAvg != 0 {
		t.Errorf("history = %+v", h)
	}
	if s, _ := json.Marshal(f.jev.state); !strings.Contains(string(s), `"end_to_end":"failed"`) {
		t.Errorf("state = %s", s)
	}
}

func TestDeadPinIsUnhealthyEvenWhenEndToEndPassed(t *testing.T) {
	f := newFixture(t, "sova-de")
	f.metrics["sova-de"] = unreach
	f.jev.answer = jev.Choice{Choice: "sova-nl", Probabilities: map[string]float64{"sova-nl": 0.35}}

	out, _, err := f.run(t, Options{})
	if err != nil || f.applies != 1 || !strings.Contains(out, "sova-de -> sova-nl (текущий нездоров") {
		t.Fatalf("out = %q, err = %v, applied %d", out, err, f.applies)
	}
}

func TestUnhealthyPinIsReleasedWhenJevFails(t *testing.T) {
	f := newFixture(t, "sova-de")
	f.e2e = probe.E2E{OK: false}
	f.jev.err = errors.New("HTTP 502")

	_, errOut, err := f.run(t, Options{})
	if err == nil || f.applies != 1 || f.state(t).Tag != "" {
		t.Fatalf("err = %v, applied %d, pin %q; want an error, one apply and no pin", err, f.applies, f.state(t).Tag)
	}
	if want := "vpn-select: sova-de нездоров и Jev недоступен, закрепление снято (leastPing): HTTP 502\n"; errOut != want {
		t.Errorf("stderr = %q, want %q", errOut, want)
	}
	// The line is already in the log: the command must not print it again.
	var reported *Reported
	if !errors.As(err, &reported) || reported.Err.Error() != "HTTP 502" || err.Error() != "HTTP 502" {
		t.Errorf("err = %#v, want a Reported wrapping the Jev error", err)
	}
}

func TestJevFailureChangesNothingElse(t *testing.T) {
	// A missing pin, and a healthy pin outside the shortlist: not Jev's
	// business either, so its failure cannot touch it.
	f := newFixture(t, "")
	f.jev.err = errors.New("timeout")
	_, errOut, err := f.run(t, Options{})
	if err == nil || f.applies != 0 || f.state(t).Tag != "" || errOut != "vpn-select: Jev недоступен, без изменений: timeout\n" {
		t.Errorf("no pin: err = %v, applied %d, stderr %q", err, f.applies, errOut)
	}

	f = newFixture(t, "sova-de")
	f.jev.err = errors.New("timeout")
	f.second()
	_, errOut, err = f.run(t, Options{})
	if err != nil || f.applies != 0 || f.state(t).Tag != "sova-de" || errOut != "" {
		t.Errorf("outside the shortlist: err = %v, applied %d, pin %q, stderr %q; want a healthy pin kept without a call", err, f.applies, f.state(t).Tag, errOut)
	}
	if f.jev.calls != 0 {
		t.Errorf("Jev was asked %d times about a healthy pin", f.jev.calls)
	}
	if st := f.state(t); st.History["sova-nl"].TCPTicks != 1 {
		t.Errorf("the tick's observations were dropped: %+v", st)
	}
}

func TestASkippedProbeIsNoEvidence(t *testing.T) {
	// Nothing listed to request through the tunnel: the pin is judged by its
	// handshake alone, and a failed probe is never recorded against it.
	f := newFixture(t, "sova-de")
	f.e2e = probe.E2E{Skipped: true}
	if out, _, err := f.run(t, Options{}); err != nil || f.applies != 0 || f.jev.calls != 0 || !strings.Contains(out, "sova-de сохранён (в шорт-листе)") {
		t.Fatalf("out = %q, err = %v, applied %d, jev %d; want the pin kept on the handshake alone", out, err, f.applies, f.jev.calls)
	}
	if h := f.state(t).History["sova-de"]; h != nil && h.PinnedRuns != 0 {
		t.Errorf("a skipped probe was recorded as a run: %+v", h)
	}
}

func TestHistoryForgetsARenumberedServer(t *testing.T) {
	// sova-de now names another server than the one whose failures the
	// history remembers: that history must not feed Jev about the new one.
	f := newFixture(t, "")
	st, _ := pin.Load(f.paths.Pin)
	st.History["sova-de"] = &pin.Stats{PinnedRuns: 20, E2EFailures: 15, Identity: "somebody-else"}
	st.Save(f.paths.Pin)
	f.jev.answer = jev.Choice{Choice: "sova-de", Probabilities: map[string]float64{"sova-de": 1}}
	if _, _, err := f.run(t, Options{}); err != nil {
		t.Fatal(err)
	}
	if h := f.jev.criteria["sova-de"].(map[string]any)["history"].(map[string]any); h["active_runs"] != 0 || h["e2e_failures"] != 0 {
		t.Errorf("the old server's history reached Jev under the new server's tag: %v", h)
	}
}

func TestUnreadablePinIsReported(t *testing.T) {
	f := newFixture(t, "sova-de")
	os.WriteFile(f.paths.Pin, []byte(`{"tag": "sova-de", `), 0o600)
	_, errOut, err := f.run(t, Options{})
	if err != nil || !strings.Contains(errOut, "vpn-select: cannot read "+f.paths.Pin+": ") || !strings.HasSuffix(errOut, ", начинаем без закрепления\n") {
		t.Errorf("err = %v, stderr = %q", err, errOut)
	}
}

func TestHistoryForgetsServersThatLeftTheList(t *testing.T) {
	f := newFixture(t, "sova-de")
	st, _ := pin.Load(f.paths.Pin)
	st.History["sova-gone"] = &pin.Stats{TCPTicks: 9}
	st.Save(f.paths.Pin)

	f.ticks(t, 1)
	st = f.state(t)
	if _, kept := st.History["sova-gone"]; kept {
		t.Error("a server that left the list is still remembered")
	}
	if st.History["sova-de"] == nil {
		t.Error("pruning lost the history of a listed server")
	}
}

func TestEndToEndFailuresAreWeighedByRate(t *testing.T) {
	state := &pin.State{History: map[string]*pin.Stats{
		"sova-once":  {TCPTicks: 1, TCPMSAvg: 20, PinnedRuns: 100, E2EFailures: 1}, // one blip in a long record
		"sova-often": {TCPTicks: 1, TCPMSAvg: 20, PinnedRuns: 10, E2EFailures: 2},
		"sova-never": {TCPTicks: 1, TCPMSAvg: 20}, // measured, never pinned
	}}
	metrics := map[string]probe.TCP{
		"sova-once": {Samples: 3, Avg: 20, Max: 20}, "sova-often": {Samples: 3, Avg: 20, Max: 20}, "sova-never": {Samples: 3, Avg: 20, Max: 20},
	}
	got := tags(shortlist(loadServers(t, []string{"sova-often", "sova-never", "sova-once"}), metrics, state))
	// Same latency: a long clean record beats the unknown, two failures in ten ticks do not.
	if want := []string{"sova-once", "sova-never", "sova-often"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("shortlist = %v, want %v", got, want)
	}
}

func TestE2ETarget(t *testing.T) {
	f := newFixture(t, "")

	os.WriteFile(f.paths.Hosts, []byte("discord.com\nyoutube.com\n"), 0o644)
	target, accept := e2eTarget(f.paths)
	if target != testObservatory || accept == nil || !accept(204) || accept(200) {
		t.Errorf("with youtube routed via VPN: target %q", target)
	}
	// youtube pinned to a server of its own: the probe would say nothing
	// about the pin under test, so the next shared domain is asked.
	os.WriteFile(f.paths.DomainPins, []byte(`{"domains":{"youtube.com":{"tag":"sova-nl","since":"2026-12-21T00:00:00Z"}}}`), 0o600)
	if target, accept = e2eTarget(f.paths); target != "https://discord.com/" || accept == nil || !accept(502) {
		t.Errorf("with youtube pinned: target %q, want discord", target)
	}
	// Every listed domain pinned: no evidence about the pin either way.
	os.WriteFile(f.paths.Hosts, []byte("youtube.com\n"), 0o644)
	if target, accept = e2eTarget(f.paths); target != "" || accept != nil {
		t.Errorf("everything pinned: target %q, want no probe", target)
	}
	// A pin the config would not carry — its tag left the list — does not
	// count: the domain rides the shared target, and is evidence again.
	os.WriteFile(f.paths.DomainPins, []byte(`{"domains":{"youtube.com":{"tag":"sova-gone","since":"2026-12-21T00:00:00Z"}}}`), 0o600)
	if target, accept = e2eTarget(f.paths); target != testObservatory || accept == nil {
		t.Errorf("stale pin: target %q, want youtube", target)
	}
	// youtube.com listed and free, but www.youtube.com — the host the probe
	// asks — pinned to a server of its own: the answer would be that
	// server's, not the pin's.
	os.WriteFile(f.paths.DomainPins, []byte(`{"domains":{"www.youtube.com":{"tag":"sova-nl","since":"2026-12-21T00:00:00Z"}}}`), 0o600)
	if target, accept = e2eTarget(f.paths); target != "https://youtube.com/" || accept == nil || !accept(502) {
		t.Errorf("www.youtube.com pinned: target %q, want the next shared domain", target)
	}
	// youtube.com itself is listed and free: any answer through it proves the
	// tunnel, so the probe asks its root rather than nothing.
	os.WriteFile(f.paths.DomainPins, []byte(`{"domains":{"www.youtube.com":{"tag":"sova-nl","since":"2026-12-21T00:00:00Z"}}}`), 0o600)
	os.WriteFile(f.paths.Hosts, []byte("youtube.com\nwww.youtube.com\n"), 0o644)
	if target, accept = e2eTarget(f.paths); target != "https://youtube.com/" || accept == nil || !accept(200) {
		t.Errorf("www.youtube.com pinned, youtube.com free: target %q, want the root of youtube.com", target)
	}
	os.WriteFile(f.paths.DomainPins, []byte("{oops"), 0o600)
	os.WriteFile(f.paths.Hosts, []byte("youtube.com\n"), 0o644)
	if target, _ = e2eTarget(f.paths); target != testObservatory {
		t.Errorf("unreadable pins: target %q, want youtube", target)
	}
	os.WriteFile(f.paths.Hosts, []byte("discord.com\nyoutube.com\n"), 0o644)
	os.Remove(f.paths.DomainPins)

	// Without the observatory's host in the list, any listed domain proves the tunnel.
	os.WriteFile(f.paths.Hosts, []byte("# only listed hosts\n1.2.3.4\ndiscord.com\n"), 0o644)
	target, accept = e2eTarget(f.paths)
	if target != "https://discord.com/" || accept == nil || !accept(502) {
		t.Errorf("without youtube: target %q", target)
	}

	os.WriteFile(f.paths.Hosts, []byte("1.2.3.4\n"), 0o644)
	if target, accept := e2eTarget(f.paths); target != "" || accept != nil {
		t.Errorf("only IPs listed: target %q, want no probe", target)
	}
	os.Remove(f.paths.Hosts)
	if target, accept := e2eTarget(f.paths); target != "" || accept != nil {
		t.Errorf("no hosts file: target %q, want no probe", target)
	}
}

func TestRouterDownSkipsTick(t *testing.T) {
	f := newFixture(t, "sova-de")
	f.routerUp = false

	out, _, err := f.run(t, Options{})
	if err != nil || f.connects != 0 || f.e2eCalls != 0 || f.jev.calls != 0 || f.applies != 0 {
		t.Fatalf("out = %q, err = %v, connects %d, e2e %d, jev %d, applied %d", out, err, f.connects, f.e2eCalls, f.jev.calls, f.applies)
	}
	if want := "vpn-select: роутер не запущен, такт пропущен\n"; out != want {
		t.Errorf("stdout = %q, want %q", out, want)
	}
}

func TestStalePinIsNoPin(t *testing.T) {
	f := newFixture(t, "sova-gone")

	out, errOut, err := f.run(t, Options{})
	if err != nil || f.applies != 1 || f.e2eCalls != 0 {
		t.Fatalf("out = %q, err = %v, applied %d, e2e %d", out, err, f.applies, f.e2eCalls)
	}
	if !strings.Contains(out, "leastPing -> sova-de") || !strings.Contains(errOut, "sova-gone исчез из списка") {
		t.Errorf("stdout = %q, stderr = %q", out, errOut)
	}
}

func TestChoiceOutsideOptionsIsAnError(t *testing.T) {
	f := newFixture(t, "")
	f.jev.answer = jev.Choice{Choice: "sova-fr", Probabilities: map[string]float64{"sova-fr": 0.9}}

	_, errOut, err := f.run(t, Options{})
	if err == nil || f.applies != 0 || f.state(t).Tag != "" {
		t.Fatalf("err = %v, applied %d, pin %q", err, f.applies, f.state(t).Tag)
	}
	if !strings.Contains(errOut, `Jev выбрал "sova-fr" вне предложенных вариантов`) {
		t.Errorf("stderr = %q", errOut)
	}
	var reported *Reported
	if !errors.As(err, &reported) {
		t.Errorf("err = %v, want it Reported so the command does not repeat the line", err)
	}
}

func TestNoLiveCandidates(t *testing.T) {
	for name, pinned := range map[string]string{"nothing alive, no pin": "", "only the unhealthy current server alive": "sova-de"} {
		f := newFixture(t, pinned)
		f.metrics = map[string]probe.TCP{}
		if pinned != "" {
			f.metrics["sova-de"] = fast
			f.e2e = probe.E2E{OK: false}
		}

		out, _, err := f.run(t, Options{})
		if err != nil || f.jev.calls != 0 || f.applies != 0 {
			t.Errorf("%s: err = %v, jev %d, applied %d", name, err, f.jev.calls, f.applies)
		}
		if want := "vpn-select: живых кандидатов нет, без изменений\n"; out != want {
			t.Errorf("%s: stdout = %q", name, out)
		}
		if pinned != "" && f.state(t).Tag != pinned {
			t.Errorf("%s: pin = %q, want it kept", name, f.state(t).Tag)
		}
	}
}

func TestDryRunChangesNothing(t *testing.T) {
	// Without a pin the rehearsal asks Jev and prints the choice it would
	// make, and writes nothing.
	f := newFixture(t, "")
	f.jev.answer = jev.Choice{Choice: "sova-nl", Confidence: 0.8, Probabilities: map[string]float64{"sova-nl": 0.6, "sova-de": 0.1}}

	out, _, err := f.run(t, Options{DryRun: true})
	if err != nil || f.applies != 0 {
		t.Fatalf("out = %q, err = %v, applied %d", out, err, f.applies)
	}
	want := "vpn-select: распределение: sova-nl 0.60, sova-de 0.10\n" +
		"vpn-select: dry run: leastPing -> sova-nl (выбор Jev, p 0.60)\n"
	if out != want {
		t.Errorf("stdout = %q, want %q", out, want)
	}
	if _, err := os.Stat(f.paths.Pin); err == nil {
		t.Error("dry run wrote selected.json")
	}

	// A healthy pin outside the shortlist is left alone by the rehearsal too.
	f = newFixture(t, "sova-de")
	f.second()
	before, _ := os.ReadFile(f.paths.Pin)
	out, _, err = f.run(t, Options{DryRun: true})
	if want := "vpn-select: dry run: sova-de сохранён (здоров, вне шорт-листа)\n"; err != nil || out != want || f.jev.calls != 0 {
		t.Errorf("out = %q, err = %v, jev asked %d; want the pin kept without a call", out, err, f.jev.calls)
	}
	if after, _ := os.ReadFile(f.paths.Pin); string(before) != string(after) {
		t.Error("dry run rewrote selected.json")
	}
}

func TestDryRunAsksNobodyAboutAHealthyPin(t *testing.T) {
	// The rehearsal keeps a healthy pin the way the tick does: Jev's
	// preference is not asked for, since it could not move the pin anyway.
	f := newFixture(t, "sova-de")
	f.jev.answer = jev.Choice{Choice: "sova-nl", Probabilities: map[string]float64{"sova-nl": 0.6, "sova-de": 0.4}}

	out, _, err := f.run(t, Options{DryRun: true})
	if want := "vpn-select: dry run: sova-de сохранён (в шорт-листе)\n"; err != nil || out != want || f.applies != 0 || f.jev.calls != 0 {
		t.Errorf("out = %q, err = %v, applied %d, jev asked %d; want the pin kept and nobody asked", out, err, f.applies, f.jev.calls)
	}
}

func TestDryRunReleasesNothing(t *testing.T) {
	f := newFixture(t, "sova-de")
	f.e2e = probe.E2E{OK: false}
	f.jev.err = errors.New("timeout")

	_, _, err := f.run(t, Options{DryRun: true})
	if err == nil || f.applies != 0 || f.state(t).Tag != "sova-de" {
		t.Fatalf("err = %v, applied %d, pin %q", err, f.applies, f.state(t).Tag)
	}
}

func TestSmoothedLatencySettlesTheRanking(t *testing.T) {
	// A single spiky tick must not demote a server that is usually fast.
	f := newFixture(t, "")
	t.Cleanup(config.Override("selector.shortlist_size = 1\npin.tcp_smoothing = 0.3"))
	f.metrics["sova-de"] = probe.TCP{Samples: 3, Avg: 41.7}
	f.metrics["sova-nl"] = probe.TCP{Samples: 3, Avg: 61.5}
	f.ticks(t, 3)
	f.metrics["sova-de"] = probe.TCP{Samples: 3, Avg: 90} // one bad tick
	out := f.ticks(t, 1)
	if st := f.state(t); st.History["sova-de"].TCPMSAvg > st.History["sova-nl"].TCPMSAvg {
		t.Fatalf("one spiky tick already demoted the faster server: %+v vs %+v", st.History["sova-de"], st.History["sova-nl"])
	}
	if !strings.Contains(out, "сохранён (в шорт-листе)") {
		t.Errorf("out = %q", out)
	}
}

func TestShortlistRanksByMeasurements(t *testing.T) {
	names := []string{"sova-fast", "sova-e2e", "sova-lossy", "sova-spiky", "sova-dead", "sova-absent"}
	state := &pin.State{History: map[string]*pin.Stats{
		"sova-fast":  {TCPTicks: 1, TCPMSAvg: 20},
		"sova-e2e":   {TCPTicks: 1, TCPMSAvg: 10, PinnedRuns: 5, E2EFailures: 2},
		"sova-lossy": {TCPTicks: 1, TCPMSAvg: 5},
		"sova-spiky": {TCPTicks: 1, TCPMSAvg: 20},
	}}
	metrics := map[string]probe.TCP{
		"sova-fast":  {Samples: 3, Avg: 20, Max: 25},
		"sova-e2e":   {Samples: 3, Avg: 10, Max: 12},
		"sova-lossy": {Samples: 2, Failures: 1, Avg: 5, Max: 6},
		"sova-spiky": {Samples: 3, Avg: 20, Max: 90},
		"sova-dead":  {Failures: 3},
	}
	servers := loadServers(t, names)
	t.Cleanup(config.Override("selector.shortlist_size = 3"))

	// Clean handshakes first, then the smoothed latency; a failure history does
	// not outrank it. The peak breaks the tie between the two 20 ms servers.
	got := tags(shortlist(servers, metrics, state))
	if want := []string{"sova-e2e", "sova-fast", "sova-spiky"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("shortlist = %v, want %v", got, want)
	}
	t.Cleanup(config.Override("selector.shortlist_size = 100"))
	if got := tags(shortlist(servers, metrics, state)); len(got) != 4 || slices.Contains(got, "sova-dead") || slices.Contains(got, "sova-absent") {
		t.Errorf("shortlist = %v, want the four reachable servers only", got)
	}
}

func TestCriteriaCarryNoAddressesOrKeys(t *testing.T) {
	f := newFixture(t, "")
	if _, _, err := f.run(t, Options{}); err != nil {
		t.Fatal(err)
	}
	criteria, _ := json.Marshal(f.jev.criteria)
	state, _ := json.Marshal(f.jev.state)
	for _, secret := range []string{"de.example", "nl.example", "secret-de", "secret-nl", "users", "vnext"} {
		if strings.Contains(string(criteria), secret) || strings.Contains(string(state), secret) {
			t.Errorf("%s leaked to Jev: %s %s", secret, criteria, state)
		}
	}
	var got map[string]struct {
		Country  string                          `json:"country"`
		Security string                          `json:"security"`
		Mux      bool                            `json:"mux"`
		TCPMS    struct{ Min, Avg, Max float64 } `json:"tcp_ms"`
	}
	json.Unmarshal(criteria, &got)
	nl := got["sova-nl"]
	if nl.Country != "nl" || nl.Security != "reality" || !nl.Mux || nl.TCPMS.Avg != 61.5 {
		t.Errorf("criteria for sova-nl = %+v", nl)
	}
	if !strings.Contains(string(state), DefaultPolicy) {
		t.Errorf("state lacks the policy: %s", state)
	}
}

func TestPolicyFromFile(t *testing.T) {
	f := newFixture(t, "")
	os.WriteFile(f.paths.Policy, []byte("  Prefer EU exits. \n"), 0o644)
	if _, _, err := f.run(t, Options{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(fmt.Sprint(f.jev.state), "Prefer EU exits.") {
		t.Errorf("state = %v", f.jev.state)
	}
}

func TestAPIKey(t *testing.T) {
	f := newFixture(t, "")
	os.WriteFile(f.paths.APIKey, []byte(" file-key \n"), 0o600)
	if key, err := apiKey(f.paths); err != nil || key != "file-key" {
		t.Errorf("apiKey from file = %q, %v", key, err)
	}
	t.Setenv("TYPESAFE_API_KEY", "env-key")
	if key, _ := apiKey(f.paths); key != "env-key" {
		t.Errorf("apiKey from env = %q", key)
	}
	t.Setenv("TYPESAFE_API_KEY", "")
	os.Remove(f.paths.APIKey)
	if _, err := apiKey(f.paths); err == nil || !strings.Contains(err.Error(), f.paths.APIKey) {
		t.Errorf("apiKey without any source = %v", err)
	}
}

func TestJevBaseURL(t *testing.T) {
	t.Setenv("VPN_SLICE_HOME", "")
	t.Setenv("VPN_SLICE_JEV_URL", "http://127.0.0.1:1")
	paths := appdir.At(t.TempDir())
	if got, err := jevBaseURL(paths); err == nil {
		t.Errorf("live directory took the environment: %q", got)
	}
	if err := os.WriteFile(paths.JevURL, []byte(testJevURL+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := jevBaseURL(paths); err != nil || got != testJevURL {
		t.Errorf("live endpoint = %q, %v; want %q", got, err, testJevURL)
	}
	t.Setenv("VPN_SLICE_HOME", t.TempDir())
	if got, err := jevBaseURL(paths); err != nil || got != "http://127.0.0.1:1" {
		t.Errorf("sandbox endpoint = %q, %v; want the environment's", got, err)
	}
	os.Remove(paths.JevURL)
	os.Unsetenv("VPN_SLICE_JEV_URL") // unset: the sandbox file decides when the environment is silent
	sandbox := appdir.At(os.Getenv("VPN_SLICE_HOME"))
	if err := os.WriteFile(sandbox.JevURL, []byte(testJevURL+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := jevBaseURL(sandbox); err != nil || got != testJevURL {
		t.Errorf("sandbox file endpoint = %q, %v; want %q", got, err, testJevURL)
	}
}

func TestLeadingAndTop(t *testing.T) {
	probabilities := map[string]float64{"a": 0.1, "b": 0.512, "c": 0.3, "d": 0.1}
	if got := leading(probabilities, 3); len(got) != 3 || got["b"] != 0.512 || got["c"] != 0.3 || got["a"]+got["d"] != 0.1 {
		t.Errorf("leading = %v, want b, c and one of the 0.1 options", got)
	}
	if got := leading(map[string]float64{"b": 1, "a": 1}, 1); len(got) != 1 {
		t.Errorf("leading with a tie = %v, want exactly one option", got)
	}
	if got := top(probabilities, 2); got != "b 0.51, c 0.30" {
		t.Errorf("top = %q", got)
	}
	if got := top(map[string]float64{"sova-de": 1}, 5); got != "sova-de 1.00" {
		t.Errorf("top = %q", got)
	}
}

func loadServers(t *testing.T, names []string) []outbound.Server {
	t.Helper()
	servers := []outbound.Server{}
	for _, name := range names {
		servers = append(servers, outbound.Server{"tag": name, "protocol": "vless"})
	}
	data, _ := json.Marshal(servers)
	path := t.TempDir() + "/server.json"
	os.WriteFile(path, data, 0o600)
	servers, err := outbound.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return servers
}

func tags(servers []outbound.Server) []string {
	var t []string
	for _, s := range servers {
		t = append(t, s.Tag())
	}
	return t
}

func TestPinIsRolledBackWhenApplyFails(t *testing.T) {
	// Apply builds from selected.json, so the new pin goes to disk first; a
	// router that cannot be switched must not keep it there. A pin the
	// router does not run would read as healthy on every later tick.
	for name, pinned := range map[string]string{"a new pin": "", "a replacement": "sova-de"} {
		f := newFixture(t, pinned)
		f.applyErr = slice.ErrNotApplied
		before, _ := os.ReadFile(f.paths.Pin)
		if pinned == "sova-de" {
			f.e2e = probe.E2E{OK: false}
		}
		_, _, err := f.run(t, Options{})
		if err == nil || f.applies != 1 {
			t.Fatalf("%s: err = %v, applied %d", name, err, f.applies)
		}
		after, _ := os.ReadFile(f.paths.Pin)
		if pinned == "" {
			if f.state(t).Tag != "" {
				t.Errorf("%s: a pin is on disk although the router was not switched: %+v", name, f.state(t))
			}
		} else if string(before) != string(after) {
			t.Errorf("%s: selected.json changed:\n%s\n%s", name, before, after)
		}
	}
}

func TestUnpinIsRolledBackWhenApplyFails(t *testing.T) {
	f := newFixture(t, "sova-de")
	f.e2e = probe.E2E{OK: false}
	f.jev.err = errors.New("timeout")
	before, _ := os.ReadFile(f.paths.Pin)
	f.applyErr = errors.New("launchctl: boom")

	_, _, err := f.run(t, Options{})
	if err == nil || f.applies != 1 || f.state(t).Tag != "sova-de" {
		t.Fatalf("err = %v, applied %d, pin %q; want the failed apply to leave the pin as it was", err, f.applies, f.state(t).Tag)
	}
	if after, _ := os.ReadFile(f.paths.Pin); string(before) != string(after) {
		t.Errorf("selected.json changed:\n%s\n%s", before, after)
	}
}

func TestPinRemembersTheServerIdentity(t *testing.T) {
	f := newFixture(t, "")
	if _, _, err := f.run(t, Options{}); err != nil {
		t.Fatal(err)
	}
	st := f.state(t)
	if st.Identity == "" || st.Identity == outbound.Identity(outbound.Server{"tag": "sova-nl", "protocol": "vless"}) {
		t.Errorf("identity = %q; want the chosen server's", st.Identity)
	}
}

func TestCriteriaAreAnAllowlist(t *testing.T) {
	// Инвариант 6: the payload is exactly these keys and nothing a provider
	// wrote — a new field would have to be added here on purpose. Checked
	// with a pin (state.current exists) and without.
	// An unhealthy pin is offered a replacement, so Jev sees state.current.
	f := newFixture(t, "sova-de")
	f.e2e = probe.E2E{OK: false, Status: 502}
	f.jev.answer = jev.Choice{Choice: "sova-nl", Probabilities: map[string]float64{"sova-nl": 1}}
	if _, _, err := f.run(t, Options{}); err != nil {
		t.Fatal(err)
	}
	state := f.jev.state.(map[string]any)
	if current, _ := state["current"].(map[string]any); !reflect.DeepEqual(slices.Sorted(maps.Keys(current)), []string{"end_to_end", "tag"}) || current["tag"] != "sova-de" {
		t.Errorf("state.current keys = %v", slices.Sorted(maps.Keys(current)))
	}
	if !reflect.DeepEqual(slices.Sorted(maps.Keys(state)), []string{"current", "metrics", "priorities"}) {
		t.Errorf("state keys = %v", slices.Sorted(maps.Keys(state)))
	}
	f = newFixture(t, "")
	f.jev.answer = jev.Choice{Choice: "sova-de", Probabilities: map[string]float64{"sova-de": 1}}
	if _, _, err := f.run(t, Options{}); err != nil {
		t.Fatal(err)
	}
	wantCriteria := []string{"connect_failures", "connect_samples", "country", "history", "mux", "security", "tcp_ms", "tcp_ms_smoothed", "transport"}
	wantHistory := []string{"active_runs", "e2e_failures", "e2e_ms_avg"}
	wantTCP := []string{"avg", "max", "min"}
	for tag, c := range f.jev.criteria {
		m, _ := c.(map[string]any)
		if !reflect.DeepEqual(slices.Sorted(maps.Keys(m)), wantCriteria) {
			t.Errorf("criteria[%s] keys = %v", tag, slices.Sorted(maps.Keys(m)))
		}
		if h, _ := m["history"].(map[string]any); !reflect.DeepEqual(slices.Sorted(maps.Keys(h)), wantHistory) {
			t.Errorf("history keys = %v", slices.Sorted(maps.Keys(h)))
		}
		if ms, _ := m["tcp_ms"].(map[string]any); !reflect.DeepEqual(slices.Sorted(maps.Keys(ms)), wantTCP) {
			t.Errorf("tcp_ms keys = %v", slices.Sorted(maps.Keys(ms)))
		}
		for _, value := range []any{m["transport"], m["security"]} {
			if value != "other" && !slices.Contains(knownTransport, fmt.Sprint(value)) && !slices.Contains(knownSecurity, fmt.Sprint(value)) {
				t.Errorf("a provider string reached Jev as it is: %v", value)
			}
		}
	}
	state = f.jev.state.(map[string]any)
	if !reflect.DeepEqual(slices.Sorted(maps.Keys(state)), []string{"metrics", "priorities"}) {
		t.Errorf("state keys = %v", slices.Sorted(maps.Keys(state)))
	}
	// A transport outside the known names is "other", not the provider's text.
	servers := []outbound.Server{{"tag": "sova-x", "protocol": "vless", "streamSettings": map[string]any{"network": "carrier-pigeon", "security": " MAGIC "}}}
	c := buildCriteria(servers, map[string]probe.TCP{}, &pin.State{History: map[string]*pin.Stats{}})["sova-x"].(map[string]any)
	if c["transport"] != "other" || c["security"] != "other" {
		t.Errorf("unknown transport/security = %v/%v, want other/other", c["transport"], c["security"])
	}
	if known("GRPC", knownTransport) != "grpc" {
		t.Error("a known name in another case is not normalised")
	}
}

func TestRunGoesThroughTheRouterAndAppliesForReal(t *testing.T) {
	// The whole command path: Run builds its own Jev client, proxy and
	// Apply. The "router" is a loopback server that serves as the proxy of
	// the Jev call and as the client port Up polls; the xray and launchctl
	// are fakes; nothing live is touched — not the shell's key either.
	t.Setenv("VPN_SLICE_HOME", t.TempDir())
	t.Setenv("TYPESAFE_API_KEY", "")
	paths, err := appdir.New()
	if err != nil {
		t.Fatal(err)
	}
	var auth atomic.Value
	var viaProxy atomic.Int32
	routerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Host == "" {
			http.Error(w, "not a proxy request", http.StatusBadRequest)
			return
		}
		viaProxy.Add(1)
		if r.URL.Host != "jev.invalid" {
			http.Error(w, "no tunnel here", http.StatusBadGateway)
			return
		}
		auth.Store(r.Header.Get("Authorization"))
		w.Write([]byte(`{"answers":{"question":{"type":"choice","choice":"sova-de","confidence":0.9,"probabilities":{"sova-de":1}}}}`))
	}))
	defer routerSrv.Close()
	savedProxy := routerProxy
	routerProxy = routerSrv.URL
	// The "router" answers on its http inbound; xray's own inbounds sit on
	// the same port, so Up sees the client port listening.
	port := routerSrv.Listener.Addr().(*net.TCPAddr).Port
	t.Cleanup(config.Override(fmt.Sprintf("ports.router_http = %d\nports.router_socks = %d", port, port)))
	if err := os.WriteFile(paths.JevURL, []byte("http://jev.invalid\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { routerProxy = savedProxy })

	// One server, reachable on loopback: a listener that accepts and closes.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()
	os.WriteFile(paths.Servers, []byte(fmt.Sprintf(`[{"tag":"sova-de","protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":%d,"users":[{"id":"6ba7b810-9dad-11d1-80b4-00c04fd430ca"}]}]}}]`, ln.Addr().(*net.TCPAddr).Port)), 0o600)
	os.WriteFile(paths.APIKey, []byte("file-key\n"), 0o600)
	os.WriteFile(paths.Hosts, []byte("typesafe.ai\n"), 0o644)
	os.WriteFile(paths.Observatory, []byte(testObservatory+"\n"), 0o600)
	stubXrayAndLaunchctl(t, paths)

	var out, errOut bytes.Buffer
	if err := Run(paths, Options{}, &out, &errOut); err != nil {
		t.Fatalf("Run: %v\n%s%s", err, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), "vpn-select: leastPing -> sova-de (выбор Jev, p 1.00)") {
		t.Errorf("stdout = %q, stderr = %q", out.String(), errOut.String())
	}
	if auth.Load() != "Bearer file-key" {
		t.Errorf("the Jev call did not go through the router's proxy with the file key: %v", auth.Load())
	}
	st, _ := pin.Load(paths.Pin)
	if st.Tag != "sova-de" || st.Identity == "" {
		t.Errorf("selected.json = %+v", st)
	}
	if data, _ := os.ReadFile(paths.Config); !strings.Contains(string(data), `"outboundTag": "sova-de"`) {
		t.Errorf("the router config was not rebuilt on the pin:\n%s", data)
	}
}

// stubXrayAndLaunchctl gives the real slice.Apply a fake xray (accepts every
// config) and a launchctl whose kickstart "starts" the test process itself.
func stubXrayAndLaunchctl(t *testing.T, paths *appdir.Paths) {
	t.Helper()
	dir := t.TempDir()
	xray := filepath.Join(dir, "xray")
	os.WriteFile(xray, []byte("#!/bin/sh\nexit 0\n"), 0o755)
	os.WriteFile(paths.Xray, []byte(xray+"\n"), 0o600)
	os.WriteFile(filepath.Join(dir, "launchctl"), []byte("#!/bin/sh\necho $PPID: \"$4\"\nexit 0\n"), 0o755)
	t.Setenv("PATH", dir)
}
