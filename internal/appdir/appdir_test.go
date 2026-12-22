package appdir

import (
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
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

func TestProxyAddresses(t *testing.T) {
	if HTTPAddress() != "127.0.0.1:10800" || SocksAddress() != "127.0.0.1:10801" {
		t.Error("client inbound addresses moved")
	}
	if HTTPProxyURL() != "http://127.0.0.1:10800" || ProbeProxyURL() != "http://127.0.0.1:10802" {
		t.Error("proxy URLs moved")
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
