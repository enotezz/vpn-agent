package selector

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/outbound"
	"vpn-agent/internal/pin"
	"vpn-agent/internal/plugin"
	"vpn-agent/internal/probe"
)

// countingDecider is a decider of the test's: it counts its calls and
// answers what it is told. Its name is not Jev's, so that a line of the
// output shows which decider the tick is talking about.
type countingDecider struct {
	calls int
	err   error
}

func (d *countingDecider) Name() string { return "счётчик" }

func (d *countingDecider) Decide(context.Context, Request) (Decision, error) {
	d.calls++
	return Decision{}, d.err
}

func TestDefaultDeciderPicksShortlistLeader(t *testing.T) {
	var d DefaultDecider
	if d.Name() != "по параметрам" {
		t.Errorf("Name() = %q", d.Name())
	}
	options := []outbound.Server{{"tag": "leader"}, {"tag": "second"}}
	decision, err := d.Decide(context.Background(), Request{Options: options})
	if err != nil || decision.Tag != "leader" || decision.Probabilities != nil {
		t.Fatalf("Decide = %+v, %v; want the first of the shortlist and no distribution", decision, err)
	}
	if _, err := d.Decide(context.Background(), Request{}); err == nil {
		t.Error("Decide without options is no error")
	}
}

func TestDeciderForEmptyRegistryGivesDefault(t *testing.T) {
	t.Cleanup(plugin.Override())
	if _, ok := DeciderFor(appdir.At(t.TempDir()), nil).(DefaultDecider); !ok {
		t.Fatal("DeciderFor over an empty registry did not give the built-in default")
	}
}

func TestDeciderForReturnsTheChosenDecider(t *testing.T) {
	t.Setenv("VPN_SLICE_HOME", t.TempDir())
	chosen := &countingDecider{}
	t.Cleanup(plugin.Override(
		plugin.Manifest{Name: "select-server-default", Kind: plugin.KindDecider, Default: true, Impl: DefaultDecider{}},
		plugin.Manifest{Name: "select-server-test", Kind: plugin.KindDecider, Impl: chosen},
		plugin.Manifest{Name: "select-server-broken", Kind: plugin.KindDecider, Impl: "not a decider"},
	))
	paths := appdir.At(t.TempDir())
	writeChoice(t, paths, "select-server-test")
	if got := DeciderFor(paths, nil); got != Decider(chosen) {
		t.Fatalf("DeciderFor = %T, want the decider the owner chose", got)
	}
	// A plugin whose implementation is no decider is no decider at all.
	writeChoice(t, paths, "select-server-broken")
	var stderr strings.Builder
	if _, ok := DeciderFor(paths, &stderr).(DefaultDecider); !ok {
		t.Fatal("a plugin that is no decider was given out as one")
	}
}

func writeChoice(t *testing.T, paths *appdir.Paths, name string) {
	t.Helper()
	if err := plugin.SaveActive(paths, plugin.Active{Choices: map[string]string{string(plugin.KindDecider): name}}); err != nil {
		t.Fatal(err)
	}
}

func TestRunWithoutKeyPinsByParameters(t *testing.T) {
	// Neither the key nor the Jev endpoint exists, and nobody needs them:
	// the default decider ranks by the measurements alone.
	f := newFixture(t, "")
	f.deps.decider = DefaultDecider{}
	out, _, err := f.run(t, Options{})
	if err != nil || f.applies != 1 || out != "vpn-select: leastPing -> sova-de (выбор по параметрам)\n" {
		t.Fatalf("out = %q, err = %v, applied %d", out, err, f.applies)
	}
	if st := f.state(t); st.Tag != "sova-de" || st.Probabilities != nil {
		t.Errorf("state = %+v", st)
	}
	out, _, err = f.run(t, Options{DryRun: true})
	if err != nil || out != "vpn-select: dry run: sova-de сохранён (в шорт-листе)\n" {
		t.Errorf("dry run over the healthy pin: out = %q, err = %v", out, err)
	}
}

func TestDryRunWithTheDefaultDeciderPrintsNoDistribution(t *testing.T) {
	f := newFixture(t, "")
	f.deps.decider = DefaultDecider{}
	out, _, err := f.run(t, Options{DryRun: true})
	if err != nil || out != "vpn-select: dry run: leastPing -> sova-de (выбор по параметрам)\n" {
		t.Fatalf("dry run = %q, err = %v; want the decision with no probability and no distribution", out, err)
	}
}

func TestDeciderSwitchKeepsHealthyPin(t *testing.T) {
	// The decider the owner turned on is down; a healthy pin is not its
	// business, and it is not even asked.
	f := newFixture(t, "sova-de")
	d := &countingDecider{err: errors.New("the decider is down")}
	f.deps.decider = d
	out, _, err := f.run(t, Options{})
	if err != nil || d.calls != 0 || out != "vpn-select: sova-de сохранён (в шорт-листе)\n" || f.state(t).Tag != "sova-de" {
		t.Fatalf("out = %q, err = %v, asked %d times, pin %q; want the pin kept and nobody asked", out, err, d.calls, f.state(t).Tag)
	}
}

func TestDeciderFailureKeepsPin(t *testing.T) {
	// A decider that fails writes no pin and names itself in the line that
	// says so.
	f := newFixture(t, "")
	f.deps.decider = &countingDecider{err: errors.New("the decider is down")}
	_, _, err := f.run(t, Options{})
	var reported *Reported
	if err == nil || !errors.As(err, &reported) || f.applies != 0 {
		t.Fatalf("err = %v, applied %d; want a reported error and nothing applied", err, f.applies)
	}
	// The tick's observations are still saved; a pin is what must not appear.
	if tag := f.state(t).Tag; tag != "" {
		t.Errorf("a failed decider left a pin: %q", tag)
	}
}

func TestCriteriaAreAnAllowlist(t *testing.T) {
	// Инвариант 6: the payload is exactly these keys and nothing a provider
	// wrote — a new field would have to be added here on purpose. Checked
	// with a pin (state.current exists) and without.
	f := newFixture(t, "sova-de")
	f.e2e = probe.E2E{OK: false, Status: 502}
	f.decider.answer = Decision{Tag: "sova-nl", Probabilities: map[string]float64{"sova-nl": 1}}
	if _, _, err := f.run(t, Options{}); err != nil {
		t.Fatal(err)
	}
	state, criteria := Criteria(f.decider.req)
	if current, _ := state["current"].(map[string]any); !reflect.DeepEqual(slices.Sorted(maps.Keys(current)), []string{"end_to_end", "tag"}) || current["tag"] != "sova-de" {
		t.Errorf("state.current keys = %v", slices.Sorted(maps.Keys(current)))
	}
	if !reflect.DeepEqual(slices.Sorted(maps.Keys(state)), []string{"current", "metrics", "priorities"}) {
		t.Errorf("state keys = %v", slices.Sorted(maps.Keys(state)))
	}
	if len(criteria) != 1 {
		t.Errorf("criteria = %v; want the shortlist without the unhealthy current server", criteria)
	}
	f = newFixture(t, "")
	f.decider.answer = Decision{Tag: "sova-de", Probabilities: map[string]float64{"sova-de": 1}}
	if _, _, err := f.run(t, Options{}); err != nil {
		t.Fatal(err)
	}
	state, criteria = Criteria(f.decider.req)
	wantCriteria := []string{"connect_failures", "connect_samples", "country", "history", "mux", "security", "tcp_ms", "tcp_ms_smoothed", "transport"}
	wantHistory := []string{"active_runs", "e2e_failures", "e2e_ms_avg"}
	wantTCP := []string{"avg", "max", "min"}
	for tag, c := range criteria {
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
				t.Errorf("a provider string reached the decider as it is: %v", value)
			}
		}
	}
	if !reflect.DeepEqual(slices.Sorted(maps.Keys(state)), []string{"metrics", "priorities"}) {
		t.Errorf("state keys = %v", slices.Sorted(maps.Keys(state)))
	}
	// A transport outside the known names is "other", not the provider's text.
	servers := []outbound.Server{{"tag": "sova-x", "protocol": "vless", "streamSettings": map[string]any{"network": "carrier-pigeon", "security": " MAGIC "}}}
	_, c := Criteria(Request{Options: servers, Metrics: map[string]probe.TCP{}, State: &pin.State{History: map[string]*pin.Stats{}}})
	got := c["sova-x"].(map[string]any)
	if got["transport"] != "other" || got["security"] != "other" {
		t.Errorf("unknown transport/security = %v/%v, want other/other", got["transport"], got["security"])
	}
	if known("GRPC", knownTransport) != "grpc" {
		t.Error("a known name in another case is not normalised")
	}
}
