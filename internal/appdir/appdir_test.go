package appdir

import (
	"io"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"vpn-agent/internal/config"
)

func TestNewHonoursOverride(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("VPN_SLICE_HOME", dir)
	p, err := New()
	if err != nil {
		t.Fatal(err)
	}
	if p.Config != filepath.Join(dir, "config.json") || p.Pin != filepath.Join(dir, "selected.json") {
		t.Fatalf("unexpected paths: %+v", p)
	}
	// The default directory is where the agents look.
	t.Setenv("VPN_SLICE_HOME", "")
	home, err := os.UserHomeDir()
	if err != nil {
		t.Skip("no home directory in this environment:", err)
	}
	if p, err = New(); err != nil || p.Dir != filepath.Join(home, ".config", "vpn-slice") {
		t.Errorf("default directory = %q, %v", p.Dir, err)
	}
}

// ownHome puts the live directory of the test under a home of its own: the
// port functions read the embedded defaults there, never the user's live
// directory.
func ownHome(t *testing.T) {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
}

func TestRouterAPIPort(t *testing.T) {
	ownHome(t)
	sandbox := t.TempDir()
	tests := []struct {
		name string
		env  map[string]string
		port int
		ok   bool
	}{
		{name: "live", env: nil, port: 10803, ok: true},
		{name: "a sandbox without one has none", env: map[string]string{"VPN_SLICE_HOME": sandbox}, ok: false},
		{name: "a sandbox names its own", env: map[string]string{"VPN_SLICE_HOME": sandbox, "VPN_SLICE_ROUTER_API_PORT": "20446"}, port: 20446, ok: true},
		{name: "not a port", env: map[string]string{"VPN_SLICE_HOME": sandbox, "VPN_SLICE_ROUTER_API_PORT": "x"}, ok: false},
		{name: "out of range", env: map[string]string{"VPN_SLICE_HOME": sandbox, "VPN_SLICE_ROUTER_API_PORT": "65536"}, ok: false},
		{name: "named for the live directory is ignored", env: map[string]string{"VPN_SLICE_ROUTER_API_PORT": "20446"}, port: 10803, ok: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("VPN_SLICE_HOME", "")
			t.Setenv("VPN_SLICE_ROUTER_API_PORT", "")
			for name, value := range tc.env {
				t.Setenv(name, value)
			}
			if port, ok := RouterAPIPort(); port != tc.port || ok != tc.ok {
				t.Errorf("RouterAPIPort() = %d, %v; want %d, %v", port, ok, tc.port, tc.ok)
			}
		})
	}
}

func TestProxyAddresses(t *testing.T) {
	ownHome(t)
	t.Setenv("VPN_SLICE_HOME", "")
	if HTTPAddress() != "127.0.0.1:10800" || SocksAddress() != "127.0.0.1:10801" {
		t.Error("client inbound addresses moved")
	}
	if HTTPAddress() != "127.0.0.1:10800" || ProbeProxyURL() != "http://127.0.0.1:10802" {
		t.Error("proxy URLs moved")
	}
	if RouterHTTPAddress() != "127.0.0.1:10810" || RouterSocksAddress() != "127.0.0.1:10811" || RouterHTTPProxyURL() != "http://127.0.0.1:10810" {
		t.Error("the router's own inbounds moved")
	}
}

// A sandbox moves the ports through the environment, and only a sandbox: the
// same variables on the live directory change nothing.
func TestSandboxPorts(t *testing.T) {
	ownHome(t)
	sandbox := t.TempDir()
	tests := []struct {
		name string
		env  map[string]string
		want [5]string // HTTPAddress, SocksAddress, RouterHTTPAddress, RouterSocksAddress, ProbeProxyURL
	}{
		{name: "no override", env: map[string]string{"VPN_SLICE_HOME": sandbox},
			want: [5]string{"127.0.0.1:10800", "127.0.0.1:10801", "127.0.0.1:10810", "127.0.0.1:10811", "http://127.0.0.1:10802"}},
		{name: "moved: the router follows at ten", env: map[string]string{"VPN_SLICE_HOME": sandbox, "VPN_SLICE_HTTP_PORT": "20443", "VPN_SLICE_SOCKS_PORT": "20444", "VPN_SLICE_PROBE_PORT": "20445"},
			want: [5]string{"127.0.0.1:20443", "127.0.0.1:20444", "127.0.0.1:20453", "127.0.0.1:20454", "http://127.0.0.1:20445"}},
		{name: "router named separately", env: map[string]string{"VPN_SLICE_HOME": sandbox, "VPN_SLICE_HTTP_PORT": "20443", "VPN_SLICE_SOCKS_PORT": "20444", "VPN_SLICE_ROUTER_HTTP_PORT": "21543", "VPN_SLICE_ROUTER_SOCKS_PORT": "21544"},
			want: [5]string{"127.0.0.1:20443", "127.0.0.1:20444", "127.0.0.1:21543", "127.0.0.1:21544", "http://127.0.0.1:10802"}},
		{name: "not a port", env: map[string]string{"VPN_SLICE_HOME": sandbox, "VPN_SLICE_HTTP_PORT": "http", "VPN_SLICE_SOCKS_PORT": "20444", "VPN_SLICE_ROUTER_HTTP_PORT": "x"},
			want: [5]string{"127.0.0.1:10800", "127.0.0.1:20444", "127.0.0.1:10810", "127.0.0.1:20454", "http://127.0.0.1:10802"}},
		{name: "out of range", env: map[string]string{"VPN_SLICE_HOME": sandbox, "VPN_SLICE_HTTP_PORT": "-1", "VPN_SLICE_SOCKS_PORT": "0", "VPN_SLICE_PROBE_PORT": "65536"},
			want: [5]string{"127.0.0.1:10800", "127.0.0.1:10801", "127.0.0.1:10810", "127.0.0.1:10811", "http://127.0.0.1:10802"}},
		{name: "ignored without VPN_SLICE_HOME", env: map[string]string{"VPN_SLICE_HTTP_PORT": "20443", "VPN_SLICE_SOCKS_PORT": "20444", "VPN_SLICE_PROBE_PORT": "20445", "VPN_SLICE_ROUTER_HTTP_PORT": "21443"},
			want: [5]string{"127.0.0.1:10800", "127.0.0.1:10801", "127.0.0.1:10810", "127.0.0.1:10811", "http://127.0.0.1:10802"}},
	}
	var names = []string{"VPN_SLICE_HTTP_PORT", "VPN_SLICE_SOCKS_PORT", "VPN_SLICE_PROBE_PORT", "VPN_SLICE_ROUTER_HTTP_PORT", "VPN_SLICE_ROUTER_SOCKS_PORT"}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// Every variable is set, the absent ones to "": a shell carrying
			// its own values cannot speak for the case.
			t.Setenv("VPN_SLICE_HOME", "")
			for _, name := range names {
				t.Setenv(name, "")
			}
			for name, value := range tc.env {
				t.Setenv(name, value)
			}
			if got := [5]string{HTTPAddress(), SocksAddress(), RouterHTTPAddress(), RouterSocksAddress(), ProbeProxyURL()}; got != tc.want {
				t.Errorf("inbounds = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestWriteAtomic(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	if err := WriteAtomic(path, []byte("first"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteAtomic(path, []byte("second"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != "second" {
		t.Fatalf("file = %q, %v; want %q", got, err, "second")
	}
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Fatalf("temporary file left behind: %v", err)
	}
}

func TestWriteAtomicNeverWidensTheMode(t *testing.T) {
	// A file rewritten with wider bits keeps what its owner gave it; a
	// narrower request narrows it.
	path := filepath.Join(t.TempDir(), "state")
	WriteAtomic(path, []byte("a"), 0o600)
	WriteAtomic(path, []byte("b"), 0o644)
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
		t.Errorf("mode widened to %v", info.Mode().Perm())
	}
	WriteAtomic(path, []byte("c"), 0o600)
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v, want 0600", info.Mode().Perm())
	}
	other := filepath.Join(t.TempDir(), "other")
	WriteAtomic(other, []byte("a"), 0o644)
	WriteAtomic(other, []byte("b"), 0o600)
	if info, _ := os.Stat(other); info.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v, want the narrower 0600", info.Mode().Perm())
	}
	// A stale temporary file written with other bits does not leak them.
	os.WriteFile(path+".tmp", []byte("stale"), 0o666)
	WriteAtomic(path, []byte("d"), 0o600)
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
		t.Errorf("stale .tmp leaked its mode: %v", info.Mode().Perm())
	}
}

func TestWriteAtomicFollowsSymlinks(t *testing.T) {
	// hosts may be a link into a dotfiles checkout: the link stays, its
	// target is what gets replaced.
	dir := t.TempDir()
	target := filepath.Join(dir, "real")
	link := filepath.Join(dir, "link")
	os.WriteFile(target, []byte("old"), 0o644)
	if err := os.Symlink(target, link); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	if err := WriteAtomic(link, []byte("new"), 0o644); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Lstat(link); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("the link became a regular file: %v, %v", info, err)
	}
	if got, _ := os.ReadFile(target); string(got) != "new" {
		t.Errorf("target = %q, want the new content", got)
	}
}

func TestWriteAtomicRefusesADanglingSymlink(t *testing.T) {
	// A link to nowhere has no target to replace: renaming over it would
	// turn the link into a plain file behind the owner's back.
	dir := t.TempDir()
	link := filepath.Join(dir, "link")
	if err := os.Symlink(filepath.Join(dir, "gone"), link); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	if err := WriteAtomic(link, []byte("x"), 0o600); err == nil {
		t.Fatal("WriteAtomic went through a dangling symlink")
	}
	if info, err := os.Lstat(link); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Errorf("the link became a regular file: %v, %v", info, err)
	}
}

func TestReadJSON(t *testing.T) {
	type small struct {
		A string `json:"a"`
	}
	path := filepath.Join(t.TempDir(), "x.json")
	var v small
	found, err := ReadJSON(path, &v)
	if err != nil || found {
		t.Fatalf("missing file: found = %v, err = %v; want false, nil", found, err)
	}
	os.WriteFile(path, []byte(`{"a":"b"}`), 0o600)
	if found, err = ReadJSON(path, &v); err != nil || !found || v.A != "b" {
		t.Fatalf("ReadJSON = %v, %v, %+v", found, err, v)
	}
	os.WriteFile(path, []byte(`{`), 0o600)
	if _, err = ReadJSON(path, &v); err == nil {
		t.Fatal("corrupt JSON is not an error")
	}
	if err := WriteJSON(path, &small{A: "c"}, 0o600); err != nil {
		t.Fatal(err)
	}
	if found, err = ReadJSON(path, &v); err != nil || !found || v.A != "c" {
		t.Fatalf("after WriteJSON: %v, %v, %+v", found, err, v)
	}
}

func TestSnapshotRestore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "file")
	absent, err := Take(path)
	if err != nil || absent.Existed() {
		t.Fatalf("Take of a missing file = %v, %v", absent, err)
	}
	os.WriteFile(path, []byte("appeared"), 0o644)
	if err := absent.Restore(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("Restore of a missing file must remove what appeared: %v", err)
	}

	before := time.Now().Add(-time.Hour)
	os.WriteFile(path, []byte("content"), 0o640)
	os.Chtimes(path, before, before)
	snap, err := Take(path)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(path, []byte("changed"), 0o600)
	if err := snap.Restore(); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(path)
	info, _ := os.Stat(path)
	if string(got) != "content" || info.Mode().Perm() != 0o640 || !info.ModTime().Equal(before) {
		t.Errorf("restored %q %v %v; want content 0640 at %v", got, info.Mode().Perm(), info.ModTime(), before)
	}
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Errorf("temporary file left behind: %v", err)
	}
}

// captureStderr routes os.Stderr into a pipe for the test; the returned
// function restores stderr, closes the write end and hands back what was
// written.
func captureStderr(t *testing.T) (written func() string) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stderr := os.Stderr
	os.Stderr = w
	return func() string {
		os.Stderr = stderr
		w.Close()
		notice, _ := io.ReadAll(r)
		return string(notice)
	}
}

func TestLockIsReusable(t *testing.T) {
	written := captureStderr(t)
	p := &Paths{LockFile: filepath.Join(t.TempDir(), "lock")}
	release, err := p.Lock()
	if err != nil {
		t.Fatal(err)
	}
	release()
	release, err = p.Lock()
	if err != nil {
		t.Fatal("second Lock after release:", err)
	}
	release()
	// Nobody held the lock: nothing was announced.
	if notice := written(); notice != "" {
		t.Errorf("an uncontended lock printed %q", notice)
	}
}

func TestLockIsExclusive(t *testing.T) {
	// Инвариант 7: пока лок держит один, второй ждёт освобождения, а не
	// проходит. Обмен сигналами вместо сна на удачу.
	written := captureStderr(t) // the waiting Lock announces itself on stderr

	p := &Paths{LockFile: filepath.Join(t.TempDir(), "lock")}
	release, err := p.Lock()
	if err != nil {
		t.Fatal(err)
	}
	acquired := make(chan struct{})
	go func() {
		second, err := p.Lock()
		if err != nil {
			return
		}
		close(acquired)
		second()
	}()
	select {
	case <-acquired:
		t.Fatal("the second Lock went through while the first held the lock")
	case <-time.After(200 * time.Millisecond):
	}
	release()
	select {
	case <-acquired:
	case <-time.After(5 * time.Second):
		t.Fatal("the second Lock never got the lock after the release")
	}
	if notice := written(); notice != "жду блокировку live-каталога: другая команда vpn-slice ещё работает\n" {
		t.Errorf("the wait was announced as %q", notice)
	}
}

func TestLaunchdDomainAndPlist(t *testing.T) {
	// Живая установка — демоны системного домена; песочница — в домене
	// пользователя, со своими plist'ами.
	home := t.TempDir()
	t.Setenv("HOME", home)
	label := config.Get().Agent("router").Label
	if label != "com.enotezz.vpn-slice" {
		t.Errorf("the router's label = %q", label)
	}
	t.Setenv("VPN_SLICE_HOME", "")
	if LaunchdDomain() != "system" {
		t.Errorf("live domain = %q, want system", LaunchdDomain())
	}
	if plist, err := Plist(label); err != nil || plist != "/Library/LaunchDaemons/"+label+".plist" {
		t.Errorf("live plist = %q, %v", plist, err)
	}
	t.Setenv("VPN_SLICE_HOME", t.TempDir())
	if want := "gui/" + strconv.Itoa(os.Geteuid()); LaunchdDomain() != want {
		t.Errorf("sandbox domain = %q, want %q", LaunchdDomain(), want)
	}
	if plist, err := Plist(label); err != nil || plist != filepath.Join(home, "Library", "LaunchAgents", label+".plist") {
		t.Errorf("sandbox plist = %q, %v", plist, err)
	}
}

func TestNeedRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root needs no elevation")
	}
	t.Setenv("VPN_SLICE_HOME", "")
	if !NeedRoot(false) {
		t.Error("a run on the live directory needs root")
	}
	if NeedRoot(true) {
		t.Error("a dry run is the user's own")
	}
	t.Setenv("VPN_SLICE_HOME", t.TempDir())
	if NeedRoot(false) {
		t.Error("a sandbox is the user's own")
	}
}

func TestTouch(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "slice.log")
	if err := Touch(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 || info.Size() != 0 {
		t.Errorf("the touched log: %v, %v, %d bytes", err, info.Mode().Perm(), info.Size())
	}
	// Что уже есть — не трогается, режим тоже.
	os.WriteFile(path, []byte("log"), 0o644)
	os.Chmod(path, 0o644)
	if err := Touch(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(path); string(data) != "log" {
		t.Errorf("an existing log was rewritten: %q", data)
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o644 {
		t.Errorf("an existing log's mode = %v, want 0644", info.Mode().Perm())
	}
}

// config.toml of the live directory overrides [ports] one key at a time; the
// router's ports follow their clients at ten unless the file names them.
func TestPortsFollowConfigToml(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("VPN_SLICE_HOME", "")
	for _, name := range []string{"VPN_SLICE_HTTP_PORT", "VPN_SLICE_SOCKS_PORT", "VPN_SLICE_PROBE_PORT", "VPN_SLICE_ROUTER_HTTP_PORT", "VPN_SLICE_ROUTER_SOCKS_PORT"} {
		t.Setenv(name, "")
	}
	paths, err := New()
	if err != nil {
		t.Fatal(err)
	}
	if paths.Settings != filepath.Join(home, ".config", "vpn-slice", "config.toml") {
		t.Fatalf("config.toml looked for at %s", paths.Settings)
	}
	os.MkdirAll(paths.Dir, 0o700)
	os.WriteFile(paths.Settings, []byte("[ports]\nfront_http = 20443\nrouter_socks = 21544\n"), 0o600)
	if got := [5]int{HTTPPort(), SocksPort(), ProbePort(), RouterHTTPPort(), RouterSocksPort()}; got != [5]int{20443, 10801, 10802, 20453, 21544} {
		t.Errorf("ports = %v, want the file's overrides over the defaults", got)
	}
	if port, ok := RouterAPIPort(); port != 10803 || !ok {
		t.Errorf("RouterAPIPort() = %d, %v; want the default of the live directory", port, ok)
	}
	os.Remove(paths.Settings)
	if got := [5]int{HTTPPort(), SocksPort(), ProbePort(), RouterHTTPPort(), RouterSocksPort()}; got != [5]int{10800, 10801, 10802, 10810, 10811} {
		t.Errorf("without config.toml the defaults moved: %v", got)
	}
}

func TestFileExists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x")
	if FileExists(path) {
		t.Error("a missing file exists")
	}
	os.WriteFile(path, nil, 0o600)
	if !FileExists(path) {
		t.Error("a present file does not exist")
	}
}
