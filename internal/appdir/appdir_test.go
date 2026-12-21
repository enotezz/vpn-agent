package appdir

import (
	"os"
	"path/filepath"
	"testing"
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

func TestLockIsReusable(t *testing.T) {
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
}
