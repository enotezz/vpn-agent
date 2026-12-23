package selector_test

import (
	"bytes"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/config"
	"vpn-agent/internal/pin"
	"vpn-agent/internal/plugin"
	"vpn-agent/internal/plugins"
	"vpn-agent/internal/selector"
)

// The whole command path with the plugins of the build: Run resolves the
// decider from plugins.json, the Jev decider builds its client and reads its
// key, and Apply runs. The "router" is a loopback server that serves as the
// proxy of the Jev call and as the port Up polls; the xray and launchctl are
// fakes; nothing live is touched — not the shell's key either.
func TestRunGoesThroughTheRouterAndAppliesForReal(t *testing.T) {
	s := newSelectSandbox(t, jevStandsIn(t))
	// The owner turned Jev on.
	if err := plugin.SaveActive(s.paths, plugin.Active{Choices: map[string]string{
		string(plugin.KindDecider): "select-server-typesafe-jev",
	}}); err != nil {
		t.Fatal(err)
	}
	s.run(t, "vpn-select: leastPing -> sova-de (выбор Jev, p 1.00)")
	if s.auth.Load() != "Bearer file-key" {
		t.Errorf("the Jev call did not go through the router's proxy with the file key: %v", s.auth.Load())
	}
}

func TestRunWithoutJevPinsByParameters(t *testing.T) {
	// No plugins.json, no key, no endpoint: the default decider ranks by the
	// measurements, and nothing is asked anywhere.
	s := newSelectSandbox(t, nil)
	s.run(t, "vpn-select: leastPing -> sova-de (выбор по параметрам)")
	if s.auth.Load() != nil {
		t.Errorf("a model was asked: %v", s.auth.Load())
	}
}

// selectSandbox is a live directory with one reachable server and the plugin
// set of the build; jev, when not nil, is the Jev endpoint the files name.
type selectSandbox struct {
	paths *appdir.Paths
	auth  *atomic.Value
}

func newSelectSandbox(t *testing.T, jev *jevStandIn) *selectSandbox {
	t.Helper()
	t.Setenv("VPN_SLICE_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	t.Setenv("TYPESAFE_API_KEY", "")
	t.Cleanup(plugin.Override(plugin.Core()))
	if err := plugins.RegisterAll(); err != nil {
		t.Fatal(err)
	}
	paths, err := appdir.New()
	if err != nil {
		t.Fatal(err)
	}
	s := &selectSandbox{paths: paths, auth: &atomic.Value{}}
	port := 0
	if jev != nil {
		s.auth = &jev.auth
		port = jev.port
		// The "router" answers on its http inbound, which is the proxy the Jev
		// call goes through; xray's own inbounds sit on the same port, so Up
		// sees the client port listening.
		t.Cleanup(config.Override(fmt.Sprintf("ports.router_http = %d\nports.router_socks = %d", port, port)))
		if err := os.WriteFile(paths.JevURL, []byte("http://jev.invalid\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(paths.APIKey, []byte("file-key\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// One server, reachable on loopback: a listener that accepts and closes.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()
	server := fmt.Sprintf(`[{"tag":"sova-de","protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":%d,"users":[{"id":"6ba7b810-9dad-11d1-80b4-00c04fd430ca"}]}]}}]`, ln.Addr().(*net.TCPAddr).Port)
	os.WriteFile(paths.Servers, []byte(server), 0o600)
	os.WriteFile(paths.Hosts, []byte("typesafe.ai\n"), 0o644)
	os.WriteFile(paths.Observatory, []byte("https://observatory.example.com/generate_204\n"), 0o600)
	stubXrayAndLaunchctl(t, paths)
	return s
}

// jevStandIn is a Jev endpoint of the test's behind a "router": a loopback
// server that proxies nothing but the Jev call and answers one choice.
type jevStandIn struct {
	auth atomic.Value
	port int
}

func jevStandsIn(t *testing.T) *jevStandIn {
	t.Helper()
	j := &jevStandIn{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Host == "" {
			http.Error(w, "not a proxy request", http.StatusBadRequest)
			return
		}
		if r.URL.Host != "jev.invalid" {
			http.Error(w, "no tunnel here", http.StatusBadGateway)
			return
		}
		j.auth.Store(r.Header.Get("Authorization"))
		w.Write([]byte(`{"answers":{"question":{"type":"choice","choice":"sova-de","confidence":0.9,"probabilities":{"sova-de":1}}}}`))
	}))
	t.Cleanup(srv.Close)
	j.port = srv.Listener.Addr().(*net.TCPAddr).Port
	return j
}

// run is one tick of vpn-select through the real Run.
func (s *selectSandbox) run(t *testing.T, wantLine string) {
	t.Helper()
	var out, errOut bytes.Buffer
	if err := selector.Run(s.paths, selector.Options{}, &out, &errOut); err != nil {
		t.Fatalf("Run: %v\n%s%s", err, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), wantLine) {
		t.Errorf("stdout = %q, stderr = %q; want it to carry %q", out.String(), errOut.String(), wantLine)
	}
	st, _ := pin.Load(s.paths.Pin)
	if st.Tag != "sova-de" || st.Identity == "" {
		t.Errorf("selected.json = %+v", st)
	}
	if data, _ := os.ReadFile(s.paths.Config); !strings.Contains(string(data), `"outboundTag": "sova-de"`) {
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
