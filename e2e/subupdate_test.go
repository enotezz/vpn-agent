package e2e

import (
	"strings"
	"testing"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/outbound"
	"vpn-agent/internal/subscription"
)

// subscribed is a sandbox with one server listed, the hosts list pinned to
// it and the router up on both: where sub-update finds the machine.
func subscribed(t *testing.T) (*sandbox, *server, int) {
	t.Helper()
	s := newSandbox(t)
	a, _, _ := aStandIn(t, s, "A", flagAD)
	s.writeList(a)
	s.writeHosts("listed.example.com")
	s.pin(a.tag)
	routerUp(s, s.apply(), 1)
	return s, a, s.routerPID()
}

// B1. A changed subscription replaces the list and the router runs on it;
// the pin survives, because the server behind its tag is the same one. With
// the selector's agent installed it is restarted at once: a renumbered tag
// must not wait for the next tick.
func TestSubUpdateAppliesAChangedListAndKicksTheSelector(t *testing.T) {
	s, a, pid := subscribed(t)
	b, _, _ := aStandIn(t, s, "B", flagBE)
	s.tagOf(b)
	p := s.usePanel(body(a, b))
	s.installAgent(appdir.AgentSelect)

	r := s.ok(s.run("sub-update"))
	want(t, "sub-update stdout", r.stdout, "sub-update: список серверов обновлён и применён", "vpn-slice: router up on 10800/10801 (1 entries)")
	if list := s.list(); len(list) != 2 || outbound.ByTag(list, b.tag) == nil {
		t.Errorf("server.json holds %s", readBytes(t, s.live.Servers))
	}
	if exists(s.live.ServersPrev) || exists(s.live.ServersNew) {
		t.Error("transaction files left behind")
	}
	if s.routerPID() == pid {
		t.Error("the router was not restarted on the new list")
	}
	cameFrom(s, "http://listed.example.com/", "A")

	// The panel saw the desktop client and this machine's name, once.
	if calls := p.requests(); len(calls) != 1 || calls[0].path != p.path ||
		calls[0].agent != "Happ/4.8.3/266/darwin/arm64" || calls[0].hwid != "E2E-HWID-0000" {
		t.Errorf("panel was asked %+v", calls)
	}
	// The router first, the selector right after it — on top of the start that
	// set the sandbox up.
	if calls := s.launchctlCalls(); len(calls) != 3 || !s.kicked(appdir.AgentSelect) || !strings.HasSuffix(calls[len(calls)-1], appdir.AgentSelect) {
		t.Errorf("launchctl calls = %q, want the router and then the selector", calls)
	}
}

// B1b. Without the selector's agent in place there is nothing to restart.
func TestSubUpdateLeavesTheSelectorAloneWhenItIsNotInstalled(t *testing.T) {
	s, a, _ := subscribed(t)
	b, _, _ := aStandIn(t, s, "B", flagBE)
	s.usePanel(body(a, b))

	s.ok(s.run("sub-update"))
	if s.kicked(appdir.AgentSelect) {
		t.Errorf("launchctl calls = %q: the selector is not installed", s.launchctlCalls())
	}
}

// B2. The panel rotated the address of a server that still answers: the
// rotation waits for its weekly window, the list and the router stay as they
// are — unless it is forced. Forced, the pin survives it: a pin knows its
// server by identity, and an address is no part of it.
func TestAnAddressRotationWaitsWhileTheAddressAnswers(t *testing.T) {
	s, a, pid := subscribed(t)
	before := readBytes(t, s.live.Servers)
	rotated := *a
	rotated.address = "localhost" // the same machine under another name
	p := s.usePanel(body(&rotated))

	r := s.ok(s.run("sub-update"))
	want(t, "sub-update stdout", r.stdout, "sub-update: без изменений (в подписке только ротация адресов)")
	if got := readBytes(t, s.live.Servers); string(got) != string(before) {
		t.Error("server.json changed on a rotation that was to wait")
	}
	if exists(s.live.ServersNew) {
		t.Error("the staged list was left behind")
	}
	if s.routerPID() != pid {
		t.Error("the router was restarted on a rotation that was to wait")
	}

	r = s.ok(s.run("sub-update", "--force"))
	want(t, "sub-update stdout", r.stdout, "sub-update: список серверов обновлён и применён")
	if addr, _ := s.list()[0].Endpoint(); addr != "localhost" {
		t.Errorf("server.json still dials %q", addr)
	}
	if s.pinned().Target(s.list()) != a.tag {
		t.Error("the pin did not survive the rotation of its own server")
	}
	if s.routerPID() == pid {
		t.Error("the router was not restarted on the rotated list")
	}
	cameFrom(s, "http://listed.example.com/", "A")
	if len(p.requests()) != 2 {
		t.Errorf("panel was asked %d times, want one per run", len(p.requests()))
	}
}

// B2b. A rotation can renumber the tags: a server that moves behind a name
// sorting elsewhere takes the other's number, and the pinned tag then names
// another server. The pin knows its server by identity: it does not follow
// the tag, and the router goes back to the balancer until the selector
// picks again.
func TestAPinDoesNotFollowARenumberedTag(t *testing.T) {
	s := newSandbox(t)
	a, _, _ := aStandIn(t, s, "A", flagAD)
	a2, _, _ := aStandIn(t, s, "A2", flagAD) // the same country: numbered by endpoint
	first, second := a, a2
	if first.port > second.port { // the port as text, the way the list is ordered
		first, second = second, first
	}
	s.writeList(a, a2)
	s.writeHosts("listed.example.com")
	s.pin(first.tag)
	routerUp(s, s.apply(), 1)
	if first.tag != "sova-ad" || second.tag != "sova-ad-2" {
		t.Fatalf("tags = %q, %q", first.tag, second.tag)
	}

	// The panel moved the first server behind a name that sorts after the
	// second's address: the same server, the same port, another address.
	moved := *first
	moved.address = "localhost"
	s.usePanel(body(&moved, second))

	r := s.ok(s.run("sub-update", "--force"))
	want(t, "sub-update stdout", r.stdout, "список серверов обновлён и применён")
	want(t, "sub-update stderr", r.stderr, "vpn-slice: закреплённый сервер sova-ad исчез из списка, сервер выбирает leastPing")
	list := s.list()
	if len(list) != 2 || list[0].Tag() != "sova-ad" || list[1].Tag() != "sova-ad-2" {
		t.Fatalf("tags after the rotation = %v", list)
	}
	if _, port := list[0].Endpoint(); port != second.port {
		t.Errorf("sova-ad is still the server at %s: the tag followed the server", first.port)
	}
	cfg := s.liveConfig()
	if !cfg.hasBalancer() {
		t.Error("the live config carries no balancer: the pin followed its tag onto another server")
	}
}

// B3. The addresses of the list stopped answering: a rotation cannot wait
// behind a benign "без изменений", it is taken at once.
func TestAnAddressRotationIsTakenAtOnceWhenTheAddressStoppedAnswering(t *testing.T) {
	s := newSandbox(t)
	a, _, _ := aStandIn(t, s, "A", flagAD)
	dead := *a
	dead.address = "127.0.0.2" // a loopback address nothing listens on
	s.writeList(&dead)
	s.writeHosts("listed.example.com")
	s.pin(dead.tag)
	routerUp(s, s.apply(), 1)
	pid := s.routerPID()
	s.usePanel(body(a))

	r := s.ok(s.run("sub-update"))
	want(t, "sub-update stdout", r.stdout, "sub-update: список серверов обновлён и применён")
	if addr, _ := s.list()[0].Endpoint(); addr != a.address {
		t.Errorf("server.json still dials %q", addr)
	}
	if s.routerPID() == pid {
		t.Error("the router was not restarted on the rotated list")
	}
	cameFrom(s, "http://listed.example.com/", "A")
}

// B4. The router does not come up on the new list: the previous list goes
// back next to the previous config, and the router runs on both.
func TestSubUpdatePutsTheListBackWhenTheRouterDoesNotComeUp(t *testing.T) {
	s, a, pid := subscribed(t)
	beforeList, beforeConfig := readBytes(t, s.live.Servers), readBytes(t, s.live.Config)
	b, _, _ := aStandIn(t, s, "B", flagBE)
	s.usePanel(body(a, b))
	s.fault("router-dies-once")

	r := s.run("sub-update")
	if r.code != 1 {
		t.Fatalf("sub-update exited %d, want 1:\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	want(t, "sub-update stderr", r.stderr, "sub-update: роутер не поднялся на новом списке, прежний список оставлен")
	if got := readBytes(t, s.live.Servers); string(got) != string(beforeList) {
		t.Error("server.json was not rolled back")
	}
	if got := readBytes(t, s.live.Config); string(got) != string(beforeConfig) {
		t.Error("config.json was not rolled back")
	}
	if exists(s.live.ServersPrev) || exists(s.live.ServersNew) || exists(s.live.ConfigPrev) {
		t.Error("transaction files left behind")
	}
	if s.routerPID() == pid {
		t.Error("the router was not restarted on the previous list")
	}
	cameFrom(s, "http://listed.example.com/", "A")
}

// B5. A backup left behind means the last run died between replacing the
// list and applying it. The previous list goes back first — the router may
// still run on it — and the fetch brings the new one again.
func TestSubUpdatePutsTheListBackAfterAnInterruptedReplace(t *testing.T) {
	s := newSandbox(t)
	a, _, _ := aStandIn(t, s, "A", flagAD)
	b, _, _ := aStandIn(t, s, "B", flagBE)
	s.writeList(a, b) // the new list, in place but never applied
	previous, err := subscription.Parse(body(a))
	if err != nil {
		t.Fatal(err)
	}
	if err := subscription.WriteServers(s.live.ServersPrev, previous); err != nil {
		t.Fatal(err)
	}
	s.writeHosts("listed.example.com")
	s.usePanel(body(a, b))

	r := s.ok(s.run("sub-update"))
	want(t, "sub-update stderr", r.stderr, "sub-update: прошлый запуск оборвался на замене списка, прежний список возвращён")
	want(t, "sub-update stdout", r.stdout, "sub-update: список серверов обновлён и применён")
	if len(s.list()) != 2 || exists(s.live.ServersPrev) || s.routerPID() == 0 {
		t.Errorf("servers %d, backup left %v, router pid %d", len(s.list()), exists(s.live.ServersPrev), s.routerPID())
	}
}

// B6. A panel that fails — an error, an empty answer, not JSON, nothing
// listening — is an error of the command, and the list stays as it was. The
// subscription's token never reaches the output.
func TestAFailedSubscriptionLeavesTheListAlone(t *testing.T) {
	s, _, pid := subscribed(t)
	before := readBytes(t, s.live.Servers)
	p := s.usePanel(before)
	for _, tc := range []struct {
		name, wantErr string
		status        int
		answer        []byte
	}{
		{name: "HTTP 500", status: 500, wantErr: "sub-update: запрос подписки не удался: HTTP 500"},
		{name: "empty answer", status: 200, wantErr: "sub-update: пустой ответ"},
		{name: "not JSON", status: 200, answer: []byte("<html>panel</html>"), wantErr: "sub-update: ответ не JSON:"},
	} {
		p.serve(tc.status, tc.answer)
		r := s.run("sub-update")
		if r.code != 1 {
			t.Errorf("%s: sub-update exited %d, want 1", tc.name, r.code)
		}
		want(t, tc.name+" stderr", r.stderr, tc.wantErr)
		wantNot(t, tc.name+" output", r.stdout+r.stderr, p.path[1:])
		if got := readBytes(t, s.live.Servers); string(got) != string(before) || exists(s.live.ServersNew) {
			t.Errorf("%s: server.json changed", tc.name)
		}
	}
	p.srv.Close()
	r := s.run("sub-update")
	if r.code != 1 {
		t.Errorf("unreachable panel: sub-update exited %d, want 1", r.code)
	}
	want(t, "unreachable panel stderr", r.stderr, "sub-update: запрос подписки не удался: ", "connection refused")
	if s.routerPID() != pid {
		t.Error("a failed fetch restarted the router")
	}
}

// B7. A rehearsal fetches and stages the list, and that is all it does.
func TestSubUpdateDryRunStagesTheListAndTouchesNothing(t *testing.T) {
	s, a, pid := subscribed(t)
	before := readBytes(t, s.live.Servers)
	b, _, _ := aStandIn(t, s, "B", flagBE)
	s.usePanel(body(a, b))

	r := s.ok(s.run("sub-update", "--dry-run"))
	want(t, "sub-update stdout", r.stdout, "sub-update: dry run: список изменён, кандидат оставлен в "+s.live.ServersNew)
	staged, err := outbound.Load(s.live.ServersNew)
	if err != nil || len(staged) != 2 {
		t.Errorf("%s holds %d servers (%v)", s.live.ServersNew, len(staged), err)
	}
	if got := readBytes(t, s.live.Servers); string(got) != string(before) {
		t.Error("the rehearsal replaced the list")
	}
	if s.routerPID() != pid || exists(s.live.ServersPrev) {
		t.Error("the rehearsal restarted the router")
	}
}
