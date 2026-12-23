package e2e

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

// selectable is a sandbox with two servers, the hosts list and the router on
// the balancer: where vpn-select finds the machine before its first choice.
func selectable(t *testing.T) (*sandbox, *server, *server, int) {
	t.Helper()
	s := newSandbox(t)
	a, _, _ := aStandIn(t, s, "A", flagAD)
	b, _, _ := aStandIn(t, s, "B", flagBE)
	s.writeList(a, b)
	s.writeHosts("listed.example.com")
	routerUp(s, s.apply(), 1)
	return s, a, b, s.routerPID()
}

// C1. Without a pin vpn-select asks Jev — through the router, on its
// ordinary inbound — and the router goes to the tag Jev named. What leaves
// for Jev is tags and numbers: no user id, no key, no address.
func TestSelectAsksJevThroughTheRouterAndPinsItsChoice(t *testing.T) {
	s, a, b, pid := selectable(t)
	j := s.useJev()
	j.choose(b.tag)

	r := s.ok(s.run("vpn-select"))
	want(t, "vpn-select stdout", r.stdout, "vpn-select: leastPing -> "+b.tag+" (выбор Jev, p 0.90)")
	if got := s.pinned().Tag; got != b.tag {
		t.Errorf("selected.json pins %q, want %q", got, b.tag)
	}
	if s.routerPID() == pid {
		t.Error("the router was not switched to the chosen server")
	}
	cameFrom(s, "http://listed.example.com/", "B")

	calls := j.requests()
	if len(calls) != 1 || calls[0].path != "/v1/systemone" || calls[0].auth != "Bearer "+s.apiKey() {
		t.Fatalf("Jev was called %+v", calls)
	}
	payload := string(calls[0].body)
	want(t, "Jev payload", payload, `"`+a.tag+`"`, `"`+b.tag+`"`) // both servers were offered
	wantNot(t, "Jev payload", payload, a.uuid, b.uuid, s.apiKey(), "127.0.0.1")
	want(t, "slice.log", s.journal(), "/v1/systemone [http-in -> direct]")
}

// C2. A Jev that fails changes nothing: no pin appears, the router stays,
// and the command exits 1.
func TestAJevFailureChangesNothing(t *testing.T) {
	s, _, _, pid := selectable(t)
	j := s.useJev()
	for _, tc := range []struct{ mode, wantErr string }{
		{mode: "500", wantErr: "vpn-select: Jev недоступен, без изменений: typesafe ai: HTTP 500"},
		{mode: "garbage", wantErr: "vpn-select: Jev недоступен, без изменений: typesafe ai: malformed response"},
	} {
		j.failWith(tc.mode)
		r := s.run("vpn-select")
		if r.code != 1 || r.stdout != "" {
			t.Errorf("%s: vpn-select exited %d with %q on stdout, want 1 and nothing", tc.mode, r.code, r.stdout)
		}
		want(t, tc.mode+" stderr", r.stderr, tc.wantErr)
		// The observations of the tick are still saved; the pin is not set.
		if s.pinned().Tag != "" || s.routerPID() != pid {
			t.Errorf("%s: the failed tick pinned a server or touched the router", tc.mode)
		}
	}
	// Without a key Jev is asked and cannot answer: the line names the
	// decider and the missing key.
	remove(s.t, s.live.APIKey)
	r := s.run("vpn-select")
	if r.code != 1 {
		t.Errorf("vpn-select exited %d without a key, want 1", r.code)
	}
	want(t, "stderr", r.stderr, "vpn-select: Jev недоступен, без изменений: нет ключа TypeSafe AI")
	if len(j.requests()) != 2 {
		t.Errorf("Jev was asked %d times, want the two failed calls", len(j.requests()))
	}
}

// C2b. An unhealthy pin is replaced at once — and when Jev is down too,
// there is nothing left to vouch for the current server: the pin goes and
// the router rides the balancer. In the container the end-to-end probe of a
// pinned server always fails (https through the tunnel to a plain origin), so
// every pin reads unhealthy here; what this pins is what follows one.
func TestAnUnhealthyPinWithJevDownHandsBackToLeastPing(t *testing.T) {
	s, a, _, pid := selectable(t)
	s.pin(a.tag)
	routerUp(s, s.apply(), 1)
	s.useJev().failWith("500")

	r := s.run("vpn-select")
	if r.code != 1 {
		t.Fatalf("vpn-select exited %d, want 1:\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	want(t, "vpn-select stderr", r.stderr, "vpn-select: "+a.tag+" нездоров и Jev недоступен, закрепление снято (leastPing): ")
	if got := s.pinned().Tag; got != "" {
		t.Errorf("selected.json still pins %q", got)
	}
	cfg := s.liveConfig()
	if s.routerPID() == pid || !cfg.hasBalancer() {
		t.Errorf("the router was not put back on the balancer (pid %d, was %d)", s.routerPID(), pid)
	}
}

// C3. The pinned server is gone: its handshake fails, and the pin is
// replaced on the same tick, whatever its record.
func TestAPinnedServerThatDiedIsReplacedAtOnce(t *testing.T) {
	s, a, b, _ := selectable(t)
	s.pin(a.tag)
	routerUp(s, s.apply(), 1)
	s.useJev().choose(b.tag)
	s.stop(a.name)

	r := s.ok(s.run("vpn-select"))
	want(t, "vpn-select stdout", r.stdout, "vpn-select: "+a.tag+" -> "+b.tag+" (текущий нездоров, p 0.90)")
	if got := s.pinned().Tag; got != b.tag {
		t.Errorf("selected.json pins %q, want %q", got, b.tag)
	}
	cameFrom(s, "http://listed.example.com/", "B")
}

// C4. A rehearsal asks Jev and prints the decision, and that is all.
func TestSelectDryRunChangesNothing(t *testing.T) {
	s, _, b, pid := selectable(t)
	s.useJev().choose(b.tag)

	r := s.ok(s.run("vpn-select", "--dry-run"))
	want(t, "vpn-select stdout", r.stdout, "vpn-select: dry run: leastPing -> "+b.tag+" (выбор Jev, p 0.90)")
	if exists(s.live.Pin) || s.routerPID() != pid {
		t.Error("the rehearsal pinned a server or touched the router")
	}
}

// C6. The decider is the owner's choice. Jev forgotten, the tick pins by the
// parameters — the leader of the shortlist — and asks nobody; the consumers
// of the kind are kicked at once, as launchd would.
func TestPluginsForgetPinsByParameters(t *testing.T) {
	s, a, b, _ := selectable(t)
	j := s.useJev()
	j.choose(b.tag)
	s.installAgent(label("select"))

	r := s.ok(s.run("vpnctl", "plugins", "forget", "select-server"))
	want(t, "vpnctl stdout", r.stdout, "select-server: по умолчанию, select-server-default", "select: запущен")
	// The commands run as a sandbox, in the user's launchd domain.
	target := fmt.Sprintf("gui/%d/%s", os.Geteuid(), label("select"))
	want(t, "the launchctl log", strings.Join(s.launchctlCalls(), "\n"), "print "+target, "kickstart "+target)

	r = s.ok(s.run("vpn-select"))
	want(t, "vpn-select stdout", r.stdout, "(выбор по параметрам)")
	if got := s.pinned().Tag; got != a.tag && got != b.tag {
		t.Errorf("selected.json pins %q, want one of the two servers", got)
	}
	if calls := j.requests(); len(calls) != 0 {
		t.Errorf("Jev was asked %d times after it was forgotten", len(calls))
	}
}

// C7. Jev turned on again: the key comes through the environment — a key on
// the command line would be in the transcript, which no secret may reach —
// is written before anything else, and the next tick asks Jev with it.
func TestPluginsUseAsksJev(t *testing.T) {
	s, _, b, _ := selectable(t)
	j := s.useJev()
	j.choose(b.tag)
	s.installAgent(label("select"))
	s.ok(s.run("vpnctl", "plugins", "forget", "select-server", "--no-start"))

	key := "e2e-key-" + newUUID(s.t)
	s.secret = append(s.secret, key)
	s.env = append(s.env, "TYPESAFE_API_KEY="+key)
	r := s.ok(s.run("vpnctl", "plugins", "use", "select-server-typesafe-jev"))
	want(t, "vpnctl stdout", r.stdout, "select-server-typesafe-jev: включён, вид select-server", "select: запущен")
	if s.apiKey() != key {
		t.Error("the key file does not hold the key the command was given")
	}

	r = s.ok(s.run("vpn-select"))
	want(t, "vpn-select stdout", r.stdout, "vpn-select: leastPing -> "+b.tag+" (выбор Jev, p 0.90)")
	if calls := j.requests(); len(calls) != 1 || calls[0].auth != "Bearer "+key {
		t.Errorf("Jev was called %d times, want once with the new key", len(calls))
	}
}

// C5. A pin on disk that the router never ran — its tick died between the
// save and the Apply — is applied before anything is measured through the
// router. With nothing listed by hand the pin is judged by its handshake
// alone: healthy, inside the shortlist, kept — and Jev is not asked.
func TestSelectAppliesTheConfigTheFilesOutgrew(t *testing.T) {
	s := newSandbox(t)
	a, _, _ := aStandIn(t, s, "A", flagAD)
	b, _, _ := aStandIn(t, s, "B", flagBE)
	s.writeList(a, b)
	s.writeHosts() // nothing listed by hand
	routerUp(s, s.apply(), 0)
	pid := s.routerPID()
	s.pin(a.tag)
	j := s.useJev()

	r := s.ok(s.run("vpn-select", "--dry-run"))
	want(t, "vpn-select stdout", r.stdout, "vpn-select: dry run: config.json не соответствует файлам живого каталога, применил бы его")
	if s.routerPID() != pid {
		t.Error("the rehearsal restarted the router")
	}

	r = s.ok(s.run("vpn-select"))
	want(t, "vpn-select stdout", r.stdout,
		"vpn-select: config.json не соответствует файлам живого каталога, применяю",
		s.upOn(0),
		"vpn-select: "+a.tag+" сохранён (в шорт-листе)")
	cfg := s.liveConfig()
	if s.routerPID() == pid || cfg.hasBalancer() {
		t.Error("the router was not switched to the pin on disk")
	}
	if len(j.requests()) != 0 { // a healthy pin is nobody's to ask about, in the rehearsal as in the tick
		t.Errorf("Jev was asked %d times about a healthy pin in the shortlist", len(j.requests()))
	}
}
