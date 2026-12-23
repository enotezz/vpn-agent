package observability

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/domainpin"
	"vpn-agent/internal/pin"
	"vpn-agent/internal/plugin"
)

// registry is the plugin set of the tests: the kernel, this plugin, a helper
// and an observatory that is no observer at all — both named in the output.
func registry(t *testing.T) {
	t.Helper()
	t.Cleanup(plugin.Override(
		plugin.Core(), Manifest(),
		plugin.Manifest{Name: "help-test", Kind: plugin.KindHelp, Default: true},
		plugin.Manifest{Name: "observatory-test", Kind: plugin.KindObservatory, Default: true, Impl: "not an observer"},
	))
}

func live(t *testing.T) *appdir.Paths {
	t.Helper()
	t.Setenv("VPN_SLICE_HOME", t.TempDir())
	paths, err := appdir.New()
	if err != nil {
		t.Fatal(err)
	}
	return paths
}

func writeHosts(t *testing.T, paths *appdir.Paths, lines ...string) {
	t.Helper()
	if err := os.WriteFile(paths.Hosts, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func metricsOf(t *testing.T, paths *appdir.Paths) string {
	t.Helper()
	var out bytes.Buffer
	if err := (Status{}).Metrics(paths, &out); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

func row(tag string, h *pin.Stats) string {
	return fmt.Sprintf("%-12s %6.1f %7d %7.1f %10d %19d\n", tag, h.TCPMSAvg, h.TCPTicks, h.E2EMSAvg, h.E2EFailures, h.PinnedRuns)
}

func TestMetricsPrintsPinHistoryAndCounts(t *testing.T) {
	registry(t)
	paths := live(t)
	faster := &pin.Stats{PinnedRuns: 142, E2EFailures: 1, E2EMSAvg: 410.5, TCPTicks: 142, TCPMSAvg: 38.2}
	slower := &pin.Stats{TCPTicks: 140, TCPMSAvg: 41}
	if err := (&pin.State{Tag: "sova-eu-19", Since: "2026-12-22T13:20:05+03:00", History: map[string]*pin.Stats{"sova-de-2": slower, "sova-eu-19": faster}}).Save(paths.Pin); err != nil {
		t.Fatal(err)
	}
	var hosts []string
	for i := 1; i <= 84; i++ {
		hosts = append(hosts, fmt.Sprintf("d%d.example.com", i))
	}
	writeHosts(t, paths, hosts...)
	pins := &domainpin.Pins{Domains: map[string]*domainpin.Pin{}}
	pins.Pin("p1.example.com", "sova-eu-19", "", "id", time.Now())
	pins.Pin("p2.example.com", "sova-de-2", "", "id", time.Now())
	if err := pins.Save(paths.DomainPins); err != nil {
		t.Fatal(err)
	}

	want := "закреплён sova-eu-19 с 2026-12-22T13:20:05+03:00\n" +
		fmt.Sprintf("%-12s %6s %7s %7s %10s %19s\n", "сервер", "tcp мс", "тактов", "e2e мс", "e2e сбоев", "закреплён тактов") +
		row("sova-eu-19", faster) + // the smoother handshake first
		row("sova-de-2", slower) +
		"hosts: доменов 84, адресов 0; закреплений доменов 2\n" +
		"плагины: help=help-test observatory=observatory-test observability=observability-status\n"
	if got := metricsOf(t, paths); got != want {
		t.Fatalf("metrics =\n%s\nwant\n%s", got, want)
	}
}

func TestMetricsWithoutPin(t *testing.T) {
	registry(t)
	paths := live(t)
	writeHosts(t, paths, "a.example.com", "b.example.com", "10.0.0.1")
	got := metricsOf(t, paths)
	if !strings.HasPrefix(got, "закрепления нет\n"+fmt.Sprintf("%-12s %6s %7s %7s %10s %19s\n", "сервер", "tcp мс", "тактов", "e2e мс", "e2e сбоев", "закреплён тактов")) {
		t.Errorf("metrics without a pin =\n%s", got)
	}
	if !strings.Contains(got, "hosts: доменов 2, адресов 1; закреплений доменов 0\n") {
		t.Errorf("the counts line is missing or wrong:\n%s", got)
	}
}

func TestMetricsCarryNoDestinations(t *testing.T) {
	// The journal of the router lists the machine's destinations; the
	// numbers must not: a domain from hosts, from watch or from a pin's URL
	// is a destination, and none of them reaches the output.
	registry(t)
	paths := live(t)
	writeHosts(t, paths, "hosts-marker.example.com", "typesafe.ai")
	os.WriteFile(paths.Watch, []byte("-watch-marker.example.com\nhttps://watch-marker.example.com/path\n"), 0o600)
	pins := &domainpin.Pins{Domains: map[string]*domainpin.Pin{}}
	pins.Pin("pins-marker.example.com", "sova-eu-19", "https://url-marker.example.com/x", "id", time.Now())
	pins.Save(paths.DomainPins)
	got := metricsOf(t, paths)
	if !strings.Contains(got, "hosts: доменов 2") || !strings.Contains(got, "закреплений доменов 1") {
		t.Fatalf("the fixtures did not reach the counts:\n%s", got)
	}
	for _, marker := range []string{"marker.example.com", "typesafe.ai", "sova-eu-19"} {
		if strings.Contains(got, marker) {
			t.Errorf("metrics names %q:\n%s", marker, got)
		}
	}
}

func TestMetricsCommandIsRegistered(t *testing.T) {
	t.Cleanup(plugin.Override(plugin.Core(), Manifest()))
	cmd, ok := plugin.FindCommand("metrics")
	if !ok || cmd.Name != "metrics" || !strings.Contains(cmd.Usage, "vpnctl metrics") {
		t.Fatalf("the observability plugin does not own the metrics command: %+v", cmd)
	}
}
