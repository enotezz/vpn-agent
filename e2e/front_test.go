package e2e

import (
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

// frontLog is what the front printed, front.log.
func (s *sandbox) frontLog() string {
	return readFile(s.t, s.live.Dir+"/front.log")
}

// F1. A destination outside the hosts list that the direct path cannot reach
// — here a name that resolves nowhere — is asked again through the VPN target
// in the same request, on the socks inbound as on the http one: the client
// gets its answer. The host rides the target from then on: one attempt at the
// direct path for both http requests, and the second one does not wait for it.
func TestTheFrontCarriesAFailedDirectRequestThroughTheVpn(t *testing.T) {
	needNXDOMAIN(t, "unlisted.example.com")
	s := newSandbox(t)
	a, exitA, _ := aStandIn(t, s, "A", flagAD)
	pinnedTo(t, s, a)

	cameFrom(s, "http://unlisted.example.com/", "A")
	cameFrom(s, "http://unlisted.example.com/", "A")
	if body, err := getSocks(s.socks, "unlisted.example.com"); err != nil || body != "ORIGIN-A\n" {
		t.Errorf("GET through socks = %q, %v: want ORIGIN-A", body, err)
	}
	journal := s.journal()
	// Every attempt left its line: one at the direct path, three through the target.
	if got := strings.Count(journal, "accepted //unlisted.example.com:80 [http-in -> direct]"); got != 1 {
		t.Errorf("the direct path was attempted %d times, want once:\n%s", got, journal)
	}
	if got := strings.Count(journal, "accepted //unlisted.example.com:80 [probe-in -> "+a.tag+"]"); got != 3 {
		t.Errorf("the VPN target carried %d requests, want 3:\n%s", got, journal)
	}
	if exitA.asked("unlisted.example.com:80") != 3 {
		t.Errorf("exit A was asked %q", exitA.snapshot())
	}
	want(t, "front.log", s.frontLog(),
		"vpn-front: слушаю 127.0.0.1:"+strconv.Itoa(s.http)+" (http), 127.0.0.1:"+strconv.Itoa(s.socks)+" (socks)",
		"vpn-front: unlisted.example.com: напрямую не отвечает (", "— через VPN")
}

// F2. A "-domain" line in watch is the user's word that a host never rides
// the VPN: the front lets its failed request fail, where an unlisted host
// without the line would have been carried through the target.
func TestTheFrontLeavesAWatchExclusionAlone(t *testing.T) {
	needNXDOMAIN(t, "blocked.example.com", "free.example.com")
	s := newSandbox(t)
	a, exitA, _ := aStandIn(t, s, "A", flagAD)
	pinnedTo(t, s, a)
	writeFile(t, s.live.Watch, "-blocked.example.com\n")

	// The exclusion: refused, and the target never asked.
	if _, _, origin, err := get(s.http, "http://blocked.example.com/"); err == nil || origin != "" {
		t.Errorf("GET %s through the front = %q, %v: want a refusal", "blocked.example.com", origin, err)
	}
	if exitA.asked("blocked.example.com:80") != 0 {
		t.Error("an excluded host travelled through the VPN")
	}
	// The same failure without the line: carried.
	cameFrom(s, "http://free.example.com/", "A")
}

// F3. The rest of socks is xray's own. A UDP ASSOCIATE through the front
// gets the one reply of the real socks inbound: the front answered the
// greeting itself, and xray's answer to that greeting stays in the front.
func TestAUdpAssociateThroughTheFrontGetsXraysOneReply(t *testing.T) {
	s := newSandbox(t)
	a, _, _ := aStandIn(t, s, "A", flagAD)
	s.writeList(a)
	s.writeHosts("listed.example.com")
	routerUp(s, s.apply(), 1)

	conn, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(s.socks), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	var method [2]byte
	conn.Write([]byte{5, 1, 0})
	if _, err := io.ReadFull(conn, method[:]); err != nil {
		t.Fatal(err)
	}
	var reply [10]byte
	conn.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		t.Fatalf("the reply to the request: %v (the method reply was %x)", err, method)
	}
	// The address and the port are xray's relay; the head of the reply says
	// that it is one reply and a success, and not xray's choice of method
	// read as the first bytes of one.
	if method != [2]byte{5, 0} || reply[0] != 5 || reply[1] != 0 || reply[2] != 0 || reply[3] != 1 {
		t.Errorf("UDP ASSOCIATE through the front: method %x, reply %x; want 0500, then xray's own success reply (05 00 00 01 …) and nothing before it", method, reply)
	}
}
