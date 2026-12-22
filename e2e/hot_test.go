package e2e

import "testing"

// A9. A change in the routing rules alone — a domain added to the hosts
// list, the pin moved to another server, the same config once more — is
// switched into the running router through its API: the same process, no
// kickstart, and the new rule routes at once. A change beyond the rules
// still restarts the router.
func TestARulesOnlyChangeNeedsNoRestart(t *testing.T) {
	s := newSandbox(t)
	a, exitA, _ := aStandIn(t, s, "A", flagAD)
	b, exitB, _ := aStandIn(t, s, "B", flagBE)
	s.writeList(a, b)
	s.writeHosts("listed.example.com")
	s.pin(a.tag)
	routerUp(s, s.apply(), 1)
	pid := s.routerPID()
	cameFrom(s, "http://listed.example.com/", "A")

	s.writeHosts("listed.example.com", "added.example.com")
	rulesApplied(s, s.apply(), pid, 2)
	cameFrom(s, "http://added.example.com/", "A")
	cameFrom(s, "http://listed.example.com/", "A")

	s.pin(b.tag)
	rulesApplied(s, s.apply(), pid, 2)
	cameFrom(s, "http://listed.example.com/", "B")
	cameFrom(s, "http://added.example.com/", "B")

	// The same config again: nothing to restart for.
	rulesApplied(s, s.apply(), pid, 2)
	if s.routerKickstarts() != 1 {
		t.Errorf("launchctl calls = %q, want the first start alone", s.launchctlCalls())
	}
	if cfg := s.liveConfig(); cfg.targets()["domain:listed.example.com"] != b.tag || cfg.targets()["domain:added.example.com"] != b.tag {
		t.Errorf("the live config does not name the rules the router runs: %v", cfg.targets())
	}
	want(t, "slice.log", s.journal(),
		"accepted //added.example.com:80 [http-in -> "+a.tag+"]",
		"accepted //added.example.com:80 [http-in -> "+b.tag+"]",
		"accepted //listed.example.com:80 [http-in -> "+b.tag+"]")
	if exitA.asked("added.example.com:80") != 1 || exitB.asked("added.example.com:80") != 1 {
		t.Errorf("the exits were asked A %q, B %q; want the added domain once through each", exitA.snapshot(), exitB.snapshot())
	}

	// The API refusing sends the same kind of change down the restart
	// transaction, with the refusal on stderr.
	s.fault("api-refused")
	s.writeHosts("listed.example.com", "added.example.com", "third.example.com")
	pid, r := s.routerPID(), s.apply()
	want(t, "vpn-slice stdout", r.stdout, s.upOn(3))
	want(t, "vpn-slice stderr", r.stderr, "vpn-slice: правила без перезапуска не применены (xray api adrules failed: exit status 1: failed to dial")
	if s.routerPID() == pid || s.routerKickstarts() != 2 {
		t.Errorf("a refused API did not restart the router: pid %d, kickstarts %d", s.routerPID(), s.routerKickstarts())
	}
	cameFrom(s, "http://third.example.com/", "B")

	// Beyond the rules — the server list changed, the pin went stale — the
	// router restarts without asking the API.
	s.writeList(a)
	s.writeHosts("listed.example.com")
	pid, r = s.routerPID(), s.apply()
	routerUp(s, r, 1)
	wantNot(t, "vpn-slice stderr", r.stderr, "правила без перезапуска")
	if s.routerPID() == pid || s.routerKickstarts() != 3 {
		t.Errorf("a changed server list did not restart the router: pid %d, kickstarts %d", s.routerPID(), s.routerKickstarts())
	}
}
