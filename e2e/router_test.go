package e2e

import (
	"strings"
	"testing"
	"time"

	"vpn-agent/internal/config"
	"vpn-agent/internal/subscription"
)

// A1. A first run on an empty directory builds the config, lets the real
// xray validate it, starts the router through the stub launchctl, and routes
// the way the README says: listed hosts through the VPN on every inbound,
// everything else direct.
func TestRouterComesUpOnTheBuiltConfig(t *testing.T) {
	s := newSandbox(t)
	a, exitA, _ := aStandIn(t, s, "A", flagAD)
	direct := newOrigin(t, "D")
	s.writeList(a)
	s.writeHosts("listed.example.com")

	routerUp(s, s.apply(), 1)

	if s.routerKickstarts() != 1 {
		t.Errorf("launchctl calls = %q, want one kickstart of the router", s.launchctlCalls())
	}
	cameFrom(s, "http://listed.example.com/", "A")
	cameFrom(s, "http://www.listed.example.com/", "A")
	cameFrom(s, "http://127.0.0.1:"+direct.port()+"/", "D")
	// probe-in rides the VPN target whatever the hosts list says.
	if status, body, origin, err := get(s.probe, "http://unlisted.example.com/"); err != nil || status != 200 || origin != "A" {
		t.Errorf("GET through probe-in = %d %q from %q, %v: want ORIGIN-A", status, body, origin, err)
	}
	if body, err := getSocks(s.socks, "listed.example.com"); err != nil || body != "ORIGIN-A\n" {
		t.Errorf("GET through socks-in = %q, %v: want ORIGIN-A", body, err)
	}
	// Every path left its line in the journal, on the outbound it took. The
	// front speaks CONNECT to xray whatever the client sent, http or socks.
	want(t, "slice.log", s.journal(),
		"accepted //listed.example.com:80 [http-in -> "+a.tag+"]",
		"accepted //www.listed.example.com:80 [http-in -> "+a.tag+"]",
		"accepted //127.0.0.1:"+direct.port()+" [http-in -> direct]",
		"accepted http://unlisted.example.com/ [probe-in -> "+a.tag+"]")
	if exitA.asked("listed.example.com:80") != 2 || exitA.asked("www.listed.example.com:80") != 1 || exitA.asked("unlisted.example.com:80") != 1 {
		t.Errorf("exit A was asked %q", exitA.snapshot())
	}
}

// A2. Without a pin the hosts rule targets the leastPing balancer, and its
// fallback is the blackhole: while no server answers the observatory — the
// stand-ins cannot serve its https probe — listed traffic is blocked, never
// sent direct.
func TestRouterBlocksListedTrafficWithoutALiveServer(t *testing.T) {
	s := newSandbox(t)
	a, _, origA := aStandIn(t, s, "A", flagAD)
	b, _, origB := aStandIn(t, s, "B", flagBE)
	s.writeList(a, b)
	s.writeHosts("listed.example.com")

	routerUp(s, s.apply(), 1)
	time.Sleep(1500 * time.Millisecond) // the observatory's first round

	blocked(s, "http://listed.example.com/", origA, origB)
	cfg := s.liveConfig()
	if got := cfg.targets(); got["domain:listed.example.com"] != config.Get().Xray.BalancerTag {
		t.Errorf("hosts rule targets %q, want the balancer", got)
	}
	if !cfg.hasBalancer() {
		t.Error("the live config carries no balancer")
	}
}

// A3. A domain pin refines the hosts rule for one domain: it rides its own
// server while the rest of the list rides the pinned one. A pin whose tag
// left the server list is dropped, and its domain rides the shared target.
func TestADomainPinSendsItsDomainThroughItsOwnServer(t *testing.T) {
	s := newSandbox(t)
	a, _, _ := aStandIn(t, s, "A", flagAD)
	b, _, _ := aStandIn(t, s, "B", flagBE)
	s.writeList(a, b)
	s.writeHosts("pinned.example.com", "shared.example.com", "stale.example.com")
	s.pin(a.tag)
	s.pinDomain("pinned.example.com", b.tag, "")
	s.pinDomain("stale.example.com", "sova-zz", "")

	r := s.apply()
	routerUp(s, r, 3)
	want(t, "vpn-slice stderr", r.stderr, "vpn-slice: сервер sova-zz домена stale.example.com исчез из списка, домен идёт через общий таргет")

	cameFrom(s, "http://pinned.example.com/", "B")
	cameFrom(s, "http://shared.example.com/", "A")
	cameFrom(s, "http://stale.example.com/", "A")
}

// A4. A pin whose server left the list is no pin: the router goes back to
// the balancer, and the command says so.
func TestAPinWhoseServerLeftTheListFallsBackToTheBalancer(t *testing.T) {
	s := newSandbox(t)
	a, _, origA := aStandIn(t, s, "A", flagAD)
	b, _, origB := aStandIn(t, s, "B", flagBE)
	s.writeList(a, b)
	s.writeHosts("listed.example.com")
	s.pin("sova-zz")

	r := s.ok(s.run("vpn-slice", "--dry-run"))
	want(t, "vpn-slice stderr", r.stderr, "vpn-slice: закреплённый сервер sova-zz исчез из списка, сервер выбирает leastPing")
	want(t, "vpn-slice stdout", r.stdout, "config valid (1 entries, target "+config.Get().Xray.BalancerTag+")")

	routerUp(s, s.apply(), 1)
	blocked(s, "http://listed.example.com/", origA, origB)
}

// A5. Every form the hosts list takes goes through the VPN — a domain with
// its subdomains, a wildcard, an address, a network — and a bad line is
// reported and skipped, not fatal.
func TestEveryHostsFormGoesThroughTheVpn(t *testing.T) {
	s := newSandbox(t)
	a, _, _ := aStandIn(t, s, "A", flagAD)
	direct := newOrigin(t, "D")
	s.writeList(a)
	s.writeHosts("listed.example.com", "*.wild.example.com", "198.51.100.7", "203.0.113.0/24", "bad entry!")

	r := s.apply()
	routerUp(s, r, 5)
	want(t, "vpn-slice stderr", r.stderr, "vpn-slice: bad entry: bad entry! — запись пропущена")

	for _, host := range []string{"listed.example.com", "deep.wild.example.com", "198.51.100.7", "203.0.113.9"} {
		cameFrom(s, "http://"+host+"/", "A")
	}
	cameFrom(s, "http://127.0.0.1:"+direct.port()+"/", "D")
}

// A6. A config the installed xray rejects never reaches the live files or
// the router: the candidate goes, the live config stays byte for byte, and
// the router keeps running the old one.
func TestAConfigXrayRejectsLeavesTheLiveFilesAlone(t *testing.T) {
	s := newSandbox(t)
	a, _, _ := aStandIn(t, s, "A", flagAD)
	s.writeList(a)
	s.writeHosts("listed.example.com")
	routerUp(s, s.apply(), 1)
	before, pid := readBytes(t, s.live.Config), s.routerPID()

	// A server list edited by hand: a transport security xray does not know.
	list := s.list()
	list[0]["streamSettings"].(map[string]any)["security"] = "nope"
	if err := subscription.WriteServers(s.live.Servers, list); err != nil {
		t.Fatal(err)
	}
	r := s.run("vpn-slice")
	if r.code != 1 {
		t.Fatalf("vpn-slice exited %d, want 1:\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	want(t, "vpn-slice stderr", r.stderr,
		"vpn-slice: generated config is invalid, service left untouched",
		`Unknown security "nope"`)
	if got := readBytes(t, s.live.Config); string(got) != string(before) {
		t.Error("config.json changed on a rejected candidate")
	}
	if exists(s.live.Candidate) || exists(s.live.ConfigPrev) {
		t.Error("transaction files left behind")
	}
	if s.routerPID() != pid || s.routerKickstarts() != 1 {
		t.Errorf("the router was restarted: pid %d, kickstarts %d", s.routerPID(), s.routerKickstarts())
	}
	cameFrom(s, "http://listed.example.com/", "A")
}

// A7. The router starts on the new config and dies on it — the config passed
// xray's test and fails at run time, a port taken away meanwhile. The API
// refuses the change first — as with a router whose API is down — so it
// takes the restart. Apply puts the previous config back and restarts the
// router on it: the live files and the router agree again, and the router
// answers on the old rules.
func TestARouterThatDiesOnTheNewConfigGetsTheOldOneBack(t *testing.T) {
	s := newSandbox(t)
	a, exitA, _ := aStandIn(t, s, "A", flagAD)
	s.writeList(a)
	s.writeHosts("listed.example.com")
	routerUp(s, s.apply(), 1)
	before, pid := readBytes(t, s.live.Config), s.routerPID()

	s.writeHosts("listed.example.com", "added.example.com")
	s.fault("api-refused")
	s.fault("router-dies-once")
	r := s.run("vpn-slice")
	if r.code != 1 {
		t.Fatalf("vpn-slice exited %d, want 1:\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	want(t, "vpn-slice stderr", r.stderr,
		"vpn-slice: правила без перезапуска не применены (xray api adrules failed: exit status 1: failed to dial",
		"vpn-slice: config.json заменён, роутер не перезапущен: router did not come up",
		"vpn-slice: config.json заменён, роутер не перезапущен, конфиг возвращён")
	if got := readBytes(t, s.live.Config); string(got) != string(before) {
		t.Error("config.json was not put back")
	}
	if exists(s.live.Candidate) || exists(s.live.ConfigPrev) {
		t.Error("transaction files left behind")
	}
	if now := s.routerPID(); now == 0 || now == pid {
		t.Errorf("router pid = %d, want a new process: the rollback restarts the router", now)
	}
	if s.routerKickstarts() != 3 {
		t.Errorf("launchctl calls = %q, want the first start, the failed one and the rollback", s.launchctlCalls())
	}
	cameFrom(s, "http://listed.example.com/", "A")
	get(s.http, "http://added.example.com/") // not on the old config: direct, and the name resolves nowhere
	if exitA.asked("added.example.com:80") != 0 {
		t.Error("the router runs the new rules: added.example.com went through the VPN")
	}
}

// A8. launchd refuses the kickstart — after the API refused the change. The
// config goes back, the second kickstart is refused too, and the router — a
// refused kickstart stops nothing — keeps serving the old one; the command
// reports both and exits 1.
func TestAKickstartLaunchdRefusesLeavesTheRouterOnItsConfig(t *testing.T) {
	s := newSandbox(t)
	a, exitA, _ := aStandIn(t, s, "A", flagAD)
	s.writeList(a)
	s.writeHosts("listed.example.com")
	routerUp(s, s.apply(), 1)
	before, pid := readBytes(t, s.live.Config), s.routerPID()

	s.writeHosts("listed.example.com", "added.example.com")
	s.fault("api-refused")
	s.fault("kickstart-refused")
	r := s.run("vpn-slice")
	if r.code != 1 {
		t.Fatalf("vpn-slice exited %d, want 1:\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	want(t, "vpn-slice stderr", r.stderr,
		"vpn-slice: config.json заменён, роутер не перезапущен: launchctl kickstart: exit status 1",
		"прежний конфиг возвращён, но роутер не поднялся на нём")
	if got := readBytes(t, s.live.Config); string(got) != string(before) {
		t.Error("config.json was not put back")
	}
	if exists(s.live.Candidate) || exists(s.live.ConfigPrev) {
		t.Error("transaction files left behind")
	}
	if s.routerPID() != pid {
		t.Errorf("router pid = %d, want %d: a refused kickstart does not touch the router", s.routerPID(), pid)
	}
	// The first start and two refused kickstarts, each refusal asking launchctl
	// whether the agent is loaded at all.
	var prints int
	for _, call := range s.launchctlCalls() {
		if strings.HasPrefix(call, "print ") {
			prints++
		}
	}
	if s.routerKickstarts() != 3 || prints != 2 {
		t.Errorf("launchctl calls = %q, want three kickstarts and a print after each refusal", s.launchctlCalls())
	}
	cameFrom(s, "http://listed.example.com/", "A")
	get(s.http, "http://added.example.com/")
	if exitA.asked("added.example.com:80") != 0 {
		t.Error("the router runs the new rules: added.example.com went through the VPN")
	}
}
