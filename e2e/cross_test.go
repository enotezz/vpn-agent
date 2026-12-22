package e2e

import (
	"os"
	"syscall"
	"testing"
	"time"
)

// E1. The lock of the live directory is waited for, with a line on stderr
// so the wait does not look like a hang — and the wait ends when the other
// command is done.
func TestACommandWaitsForTheLockOfTheLiveDirectory(t *testing.T) {
	s := newSandbox(t)
	a, _, _ := aStandIn(t, s, "A", flagAD)
	s.writeList(a)
	s.writeHosts("listed.example.com")
	routerUp(s, s.apply(), 1)

	// Another command holds the lock: this process stands in for it.
	f, err := os.OpenFile(s.live.LockFile, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	closed := false
	t.Cleanup(func() {
		if !closed {
			f.Close()
		}
	})
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatalf("the lock is taken already: %v", err)
	}

	st := s.start("vpn-slice")
	if !st.stderr.within("жду блокировку live-каталога: другая команда vpn-slice ещё работает", 10*time.Second) {
		st.cmd.Process.Kill()
		s.wait(st)
		t.Fatal("vpn-slice did not say it waits for the lock")
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	f.Close()
	closed = true

	if r := s.wait(st); r.code != 0 {
		t.Fatalf("vpn-slice exited %d after the lock was released:\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	if s.routerKickstarts() != 2 {
		t.Errorf("launchctl calls = %q, want the first start and the one after the wait", s.launchctlCalls())
	}
}
