package probe

import (
	"encoding/json"
	"net"
	"strconv"
	"testing"
	"time"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/outbound"
	"vpn-agent/internal/plugin"
)

// silentObserver is an observer of the test's: it answers nothing.
type silentObserver struct{}

func (silentObserver) Connect(outbound.Server, int, time.Duration) TCP { return TCP{} }
func (silentObserver) ConnectAll([]outbound.Server, int, time.Duration, int) map[string]TCP {
	return map[string]TCP{}
}
func (silentObserver) ThroughRouter(string, string, time.Duration, func(int) bool) E2E {
	return E2E{Skipped: true}
}
func (silentObserver) Direct(string, time.Duration, func(int) bool) E2E { return E2E{Skipped: true} }

func TestObserverForEmptyRegistryGivesTCP(t *testing.T) {
	t.Cleanup(plugin.Override())
	if _, ok := ObserverFor(appdir.At(t.TempDir()), nil).(TCPObserver); !ok {
		t.Fatal("ObserverFor over an empty registry did not give the TCP observer")
	}
}

func TestObserverForReturnsTheChosenObserver(t *testing.T) {
	t.Setenv("VPN_SLICE_HOME", t.TempDir())
	chosen := silentObserver{}
	t.Cleanup(plugin.Override(
		plugin.Manifest{Name: "observatory-tcp", Kind: plugin.KindObservatory, Default: true, Impl: TCPObserver{}},
		plugin.Manifest{Name: "observatory-test", Kind: plugin.KindObservatory, Impl: chosen},
		plugin.Manifest{Name: "observatory-broken", Kind: plugin.KindObservatory, Impl: "not an observer"},
	))
	paths := appdir.At(t.TempDir())
	if err := plugin.SaveActive(paths, plugin.Active{Choices: map[string]string{string(plugin.KindObservatory): "observatory-test"}}); err != nil {
		t.Fatal(err)
	}
	if got := ObserverFor(paths, nil); got != Observer(chosen) {
		t.Fatalf("ObserverFor = %T, want the observer the owner chose", got)
	}
	if err := plugin.SaveActive(paths, plugin.Active{Choices: map[string]string{string(plugin.KindObservatory): "observatory-broken"}}); err != nil {
		t.Fatal(err)
	}
	if _, ok := ObserverFor(paths, nil).(TCPObserver); !ok {
		t.Fatal("a plugin that is no observer was given out as one")
	}
}

func TestTCPObserverMeasuresAReachableServer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	server := outbound.Server{
		"tag":      "sova-loop",
		"protocol": "vless",
		"settings": map[string]any{"vnext": []any{map[string]any{"address": "127.0.0.1", "port": json.Number(strconv.Itoa(ln.Addr().(*net.TCPAddr).Port))}}},
	}
	dead := outbound.Server{
		"tag":      "sova-dead",
		"protocol": "vless",
		"settings": map[string]any{"vnext": []any{map[string]any{"address": "127.0.0.1", "port": json.Number(strconv.Itoa(closedPort(t)))}}},
	}
	var o TCPObserver
	if got := o.Connect(server, 2, time.Second); !got.Alive() || got.Samples != 2 {
		t.Errorf("Connect = %+v; want two handshakes answered", got)
	}
	all := o.ConnectAll([]outbound.Server{server}, 1, time.Second, 1)
	if got := all["sova-loop"]; !got.Alive() {
		t.Errorf("ConnectAll = %+v; want the handshake answered", got)
	}
	if got := o.Connect(dead, 1, 200*time.Millisecond); got.Alive() {
		t.Errorf("Connect to a closed port = %+v; want no answer", got)
	}
}

func closedPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port
}
