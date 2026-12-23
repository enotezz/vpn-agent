package add

import (
	"bytes"
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/config"
	"vpn-agent/internal/launchdstub"
)

// addFixture is a sandbox with a hosts list, a stand-in server and an
// xray-path naming a fake binary: Apply finds xray through it the way the
// agents do. xrayScript is what the binary runs.
func addFixture(t *testing.T, hostsText, xrayScript string) *appdir.Paths {
	t.Helper()
	t.Setenv("VPN_SLICE_HOME", t.TempDir())
	paths, err := appdir.New()
	if err != nil {
		t.Fatal(err)
	}
	xray := filepath.Join(t.TempDir(), "xray")
	if err := os.WriteFile(xray, []byte("#!/bin/sh\n"+xrayScript+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.Xray, []byte(xray+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.Hosts, []byte(hostsText), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.Observatory, []byte("https://observatory.example.com/generate_204\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	servers := `[{"tag":"sova-de","protocol":"vless","settings":{"vnext":[{"address":"de.example","port":443,"users":[{"id":"00000000-0000-0000-0000-00000000000a"}]}]}}]`
	if err := os.WriteFile(paths.Servers, []byte(servers), 0o600); err != nil {
		t.Fatal(err)
	}
	return paths
}

const okXray = "exit 0"

// routerUpAt points WaitUp's ports at a listener of the test, never at the
// live router's.
func routerUpAt(t *testing.T) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	t.Cleanup(config.Override("ports.router_http = " + port + "\nports.router_socks = " + port))
	t.Cleanup(func() { ln.Close() })
}

func hostsOf(t *testing.T, paths *appdir.Paths) string {
	t.Helper()
	data, err := os.ReadFile(paths.Hosts)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestAddHostsAddsAndApplies(t *testing.T) {
	log := launchdstub.Launchctl(t, "exit 0")
	paths := addFixture(t, "typesafe.ai\n", okXray)
	routerUpAt(t)

	var buf bytes.Buffer
	if err := AddHosts(paths, &buf, []string{"new.example"}, false); err != nil {
		t.Fatal(err)
	}
	if got := hostsOf(t, paths); !strings.Contains(got, "new.example # vpnctl ") {
		t.Errorf("hosts без добавленной строки:\n%s", got)
	}
	if out := buf.String(); !strings.Contains(out, "new.example: добавлено") {
		t.Errorf("output = %q, want the addition reported", out)
	}
	if _, err := os.Stat(paths.Config); err != nil {
		t.Errorf("config.json не заменён: %v", err)
	}
	if _, err := os.Stat(paths.ConfigPrev); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("config.json.prev остался: %v", err)
	}
	if got := launchdstub.Calls(t, log); len(got) == 0 || !strings.Contains(got[0], "kickstart") {
		t.Errorf("launchctl calls = %q, want the restart", got)
	}
	// Блокировка пережила команду.
	release, err := paths.Lock()
	if err != nil {
		t.Fatalf("the lock did not survive the command: %v", err)
	}
	release()
}

func TestAddHostsRollsBackWhenTheRouterDoesNotStart(t *testing.T) {
	launchdstub.Launchctl(t, "exit 1")
	launchdstub.Plist(t, launchdstub.Label("router"))
	paths := addFixture(t, "typesafe.ai\n", okXray)
	if err := os.WriteFile(paths.Config, []byte(`{"live":true}`), 0o600); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	err := AddHosts(paths, &buf, []string{"new.example"}, false)
	if err == nil || !strings.Contains(err.Error(), "hosts откачен") {
		t.Fatalf("err = %v, want the rollback reported", err)
	}
	if got := hostsOf(t, paths); got != "typesafe.ai\n" {
		t.Errorf("hosts не откачен:\n%s", got)
	}
	data, err := os.ReadFile(paths.Config)
	if err != nil || string(data) != `{"live":true}` {
		t.Errorf("config.json = %q, %v; want the previous config back", data, err)
	}
}

func TestAddHostsRollsBackWhenXrayRejects(t *testing.T) {
	launchdstub.Launchctl(t, "exit 0")
	paths := addFixture(t, "typesafe.ai\n", "echo 'Failed to start: boom'; exit 1")

	var buf bytes.Buffer
	err := AddHosts(paths, &buf, []string{"new.example"}, false)
	if err == nil || !strings.Contains(err.Error(), "hosts откачен") {
		t.Fatalf("err = %v, want the rollback reported", err)
	}
	if got := hostsOf(t, paths); got != "typesafe.ai\n" {
		t.Errorf("hosts не откачен:\n%s", got)
	}
	if _, err := os.Stat(paths.Candidate); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("кандидат остался: %v", err)
	}
	if _, err := os.Stat(paths.Config); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("конфиг заменён отклонённым кандидатом: %v", err)
	}
}

func TestAddHostsDryRunWritesNothing(t *testing.T) {
	log := launchdstub.Launchctl(t, "exit 0")
	paths := addFixture(t, "typesafe.ai\n", okXray)

	var buf bytes.Buffer
	if err := AddHosts(paths, &buf, []string{"new.example", "typesafe.ai"}, true); err != nil {
		t.Fatal(err)
	}
	if got := hostsOf(t, paths); got != "typesafe.ai\n" {
		t.Errorf("hosts изменён сухим прогоном:\n%s", got)
	}
	if out := buf.String(); !strings.Contains(out, "new.example: будет добавлено") ||
		!strings.Contains(out, "typesafe.ai: уже в hosts") {
		t.Errorf("output = %q", out)
	}
	if _, err := os.Stat(paths.Candidate); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("сухой прогон оставил кандидата: %v", err)
	}
	if _, err := os.Stat(log); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("сухой прогон вызвал launchctl: %v", err)
	}
}

func TestAddHostsAllPresentSkipsApply(t *testing.T) {
	log := launchdstub.Launchctl(t, "exit 0")
	paths := addFixture(t, "typesafe.ai\nsub.typesafe.ai\n", okXray)

	var buf bytes.Buffer
	if err := AddHosts(paths, &buf, []string{"deep.sub.typesafe.ai", "typesafe.ai"}, false); err != nil {
		t.Fatal(err)
	}
	if got := hostsOf(t, paths); got != "typesafe.ai\nsub.typesafe.ai\n" {
		t.Errorf("hosts изменён без добавлений:\n%s", got)
	}
	if out := buf.String(); !strings.Contains(out, "typesafe.ai: уже в hosts") ||
		!strings.Contains(out, "deep.sub.typesafe.ai: уже в hosts") {
		t.Errorf("output = %q", out)
	}
	if _, err := os.Stat(paths.Candidate); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("кандидат построен без добавлений: %v", err)
	}
	if _, err := os.Stat(log); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("launchctl вызван без добавлений: %v", err)
	}
}

func TestAddHostsRejectsABadEntry(t *testing.T) {
	paths := addFixture(t, "typesafe.ai\n", okXray)

	err := AddHosts(paths, &bytes.Buffer{}, []string{"https://x.example/path"}, false)
	if err == nil || !strings.Contains(err.Error(), "не домен и не адрес") {
		t.Fatalf("err = %v, want the entry refused", err)
	}
	if got := hostsOf(t, paths); got != "typesafe.ai\n" {
		t.Errorf("hosts изменён отказанным аргументом:\n%s", got)
	}
}
