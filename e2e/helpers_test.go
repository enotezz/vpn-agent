package e2e

import (
	"net"
	"os"
	"strconv"
	"strings"
	"testing"

	"vpn-agent/internal/config"
)

// label is the launchd label of an agent, the way the commands name it.
func label(agent string) string { return config.Get().Agent(agent).Label }

// aStandIn is a stand-in with its own exit and origin, named name: a request
// that comes out of it carries "ORIGIN-<name>".
func aStandIn(t *testing.T, s *sandbox, name, remarks string) (*server, *exit, *origin) {
	t.Helper()
	o := newOrigin(t, name)
	e := newExit(t, name, o)
	return s.startServer(remarks, e), e, o
}

func (o *origin) port() string { return strconv.Itoa(o.srv.Listener.Addr().(*net.TCPAddr).Port) }

func (o *origin) snapshot() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]string(nil), o.hits...)
}

// liveConfig is config.json as the tests read it.
func (s *sandbox) liveConfig() xconfig {
	s.t.Helper()
	var cfg xconfig
	mustJSON(s.t, s.live.Config, &cfg)
	return cfg
}

// targets is the outbound tag of every routing rule of the live config that
// names a domain or an IP: what the hosts list and the pins send there.
func (cfg *xconfig) targets() map[string]string {
	out := map[string]string{}
	for _, r := range cfg.Routing.Rules {
		if r.Type == "field" && len(r.InboundTag) == 0 {
			target := r.OutboundTag
			if target == "" {
				target = r.BalancerTag
			}
			for _, d := range append(append([]string(nil), r.Domain...), r.IP...) {
				out[d] = target
			}
		}
	}
	return out
}

// hasBalancer reports whether the live config carries the leastPing balancer.
func (cfg *xconfig) hasBalancer() bool {
	for _, b := range cfg.Routing.Balancers {
		if b.Tag == config.Get().Xray.BalancerTag {
			return true
		}
	}
	return false
}

// cameFrom fails unless the router's http inbound had url answered by the
// origin named name — through its exit, so by its server.
func cameFrom(s *sandbox, rawURL, name string) {
	s.t.Helper()
	status, body, origin, err := get(s.http, rawURL)
	if err != nil {
		s.t.Fatalf("GET %s through http-in: %v", rawURL, err)
	}
	if status != 200 || origin != name || body != "ORIGIN-"+name+"\n" {
		s.t.Fatalf("GET %s through http-in = %d %q from %q, want ORIGIN-%s", rawURL, status, body, origin, name)
	}
}

// blocked fails unless the router let none of the request through: no origin
// saw it, whatever status the client got.
func blocked(s *sandbox, rawURL string, origins ...*origin) {
	s.t.Helper()
	before := make([][]string, len(origins))
	for i, o := range origins {
		before[i] = o.snapshot()
	}
	get(s.http, rawURL) // a blocked connection is closed: the error is the point
	for i, o := range origins {
		if got := o.snapshot(); len(got) != len(before[i]) {
			s.t.Fatalf("GET %s reached %s: the router let it through", rawURL, o.name)
		}
	}
}

// upOn is the line vpn-slice prints once the router came up on the ports
// of this sandbox.
func (s *sandbox) upOn(entries int) string {
	return "vpn-slice: router up on " + strconv.Itoa(s.router) + "/" + strconv.Itoa(s.routerSocks) + " (" + strconv.Itoa(entries) + " entries)"
}

// routerUp asserts the state after a successful apply: the command said so,
// the stub launchctl runs a router on the built config with the sandbox's
// ports, and nothing of the transaction is left over.
func routerUp(s *sandbox, r result, entries int) {
	s.t.Helper()
	want(s.t, "vpn-slice stdout", r.stdout, s.upOn(entries))
	if exists(s.live.ConfigPrev) || exists(s.live.Candidate) {
		s.t.Error("transaction files left behind")
	}
	if s.routerPID() == 0 {
		s.t.Fatal("the stub launchctl runs no router")
	}
	for _, in := range s.liveConfig().Inbounds {
		want := map[string]int{"http-in": s.router, "socks-in": s.routerSocks, "probe-in": s.probe}[in.Tag]
		if in.Port != want {
			s.t.Errorf("%s listens on %d, want %d", in.Tag, in.Port, want)
		}
	}
}

// rulesApplied asserts a hot apply: the command said so and did not
// restart, the router is the process it was, and nothing of the transaction
// is left over.
func rulesApplied(s *sandbox, r result, pid, entries int) {
	s.t.Helper()
	want(s.t, "vpn-slice stdout", r.stdout, "vpn-slice: правила применены без перезапуска ("+strconv.Itoa(entries)+" entries)")
	wantNot(s.t, "vpn-slice stdout", r.stdout, "router up on")
	if exists(s.live.ConfigPrev) || exists(s.live.Candidate) {
		s.t.Error("transaction files left behind")
	}
	if pid == 0 || s.routerPID() != pid {
		s.t.Errorf("the router is another process for a rules-only change: pid %d, want %d", s.routerPID(), pid)
	}
}

// kicked reports whether the stub launchctl was asked to kickstart label.
func (s *sandbox) kicked(label string) bool {
	want := "kickstart -kp gui/" + strconv.Itoa(os.Geteuid()) + "/" + label
	for _, call := range s.launchctlCalls() {
		if call == want {
			return true
		}
	}
	return false
}

// routerKickstarts is how many times the stub was asked to restart the router.
func (s *sandbox) routerKickstarts() int {
	n := 0
	for _, call := range s.launchctlCalls() {
		if strings.HasPrefix(call, "kickstart ") && strings.HasSuffix(call, "/"+label("router")) {
			n++
		}
	}
	return n
}

// needNXDOMAIN skips when the resolver would answer for the domains the
// sense scenarios need unreachable: a resolver that hijacks every name makes
// the direct path answer, and no domain ever reads as restricted.
func needNXDOMAIN(t *testing.T, hosts ...string) {
	t.Helper()
	for _, host := range hosts {
		if _, err := net.LookupHost(host); err == nil {
			t.Skipf("the resolver answers for %s: the direct path would not fail", host)
		}
	}
}

func remove(t *testing.T, path string) {
	t.Helper()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
}

func lines(text string) []string {
	var out []string
	for _, line := range strings.Split(text, "\n") {
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}
