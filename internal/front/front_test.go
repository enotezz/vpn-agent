package front

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"vpn-agent/internal/hosts"
)

// act is what a stand-in inbound does with a CONNECT.
type act int

const (
	serve  act = iota // tunnels to its echo
	refuse            // answers 503: the dial failed
	reset             // answers 200 and closes at once: a DPI's reset
	silent            // answers 200 and never speaks: a DPI's drop
)

// inbound stands in for one of xray's http inbounds: it takes CONNECTs and
// does what its behaviour says for the host, tunneling to its destination
// when it serves.
type inbound struct {
	name    string
	ln      net.Listener
	dest    net.Addr
	mu      sync.Mutex
	asks    []string
	behaved []act
	act     func(host string) act
}

func newInbound(t *testing.T, name string, dest net.Addr, act func(string) act) *inbound {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	in := &inbound{name: name, ln: ln, dest: dest, act: act}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go in.take(conn)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return in
}

func (in *inbound) addr() string { return in.ln.Addr().String() }

// askedFor is how many CONNECTs to target the inbound took, with the
// behaviours it gave them, in order.
func (in *inbound) askedFor(target string) (int, []act) {
	in.mu.Lock()
	defer in.mu.Unlock()
	n := 0
	var acts []act
	for i, ask := range in.asks {
		if ask == target {
			n++
			acts = append(acts, in.behaved[i])
		}
	}
	return n, acts
}

// behave replaces what the inbound does.
func (in *inbound) behave(act func(string) act) {
	in.mu.Lock()
	defer in.mu.Unlock()
	in.act = act
}

func (in *inbound) take(conn net.Conn) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(conn)
	req, err := http.ReadRequest(br)
	if err != nil || req.Method != http.MethodConnect {
		return
	}
	host, _, err := net.SplitHostPort(req.Host)
	if err != nil {
		host = req.Host
	}
	in.mu.Lock()
	in.asks = append(in.asks, req.Host)
	a := in.act(host)
	in.behaved = append(in.behaved, a)
	in.mu.Unlock()
	const ok = "HTTP/1.1 200 Connection established\r\n\r\n"
	switch a {
	case refuse:
		io.WriteString(conn, "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n")
	case reset:
		io.WriteString(conn, ok)
	case silent:
		io.WriteString(conn, ok)
		io.Copy(io.Discard, br) // until the front gives up on it
	default:
		up, err := net.Dial("tcp", in.dest.String())
		if err != nil {
			return
		}
		defer up.Close()
		io.WriteString(conn, ok)
		go func() {
			io.Copy(up, br)
			closeWrite(up)
		}()
		io.Copy(conn, up)
	}
}

// newEcho is a destination that answers every connection with prefix and
// the client's line: the answer names the path it took.
func newEcho(t *testing.T, prefix string) net.Addr {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(10 * time.Second))
				line, err := bufio.NewReader(conn).ReadString('\n')
				if err != nil {
					return
				}
				io.WriteString(conn, prefix+line)
			}()
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return ln.Addr()
}

// webServer is a plain http destination that remembers every request head it
// was sent and answers with its name, after delay if it has one.
type webServer struct {
	ln    net.Listener
	name  string
	delay time.Duration

	mu   sync.Mutex
	seen [][]byte
}

func newWebServer(t *testing.T, name string) *webServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	w := &webServer{ln: ln, name: name}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go w.take(conn)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return w
}

// heads are the request heads the server was sent, in order.
func (w *webServer) heads() [][]byte {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([][]byte(nil), w.seen...)
}

func (w *webServer) take(conn net.Conn) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	head, err := readHead(bufio.NewReader(conn))
	if err != nil {
		return
	}
	w.mu.Lock()
	w.seen = append(w.seen, head)
	w.mu.Unlock()
	body := "ORIGIN-" + w.name + "\n"
	if w.delay > 0 {
		time.Sleep(w.delay)
	}
	fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
}

// associateReply is what xray's socks inbound answers a UDP ASSOCIATE: the
// relay it listens on, here marked so that it cannot pass for the front's
// own reply.
var associateReply = []byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 80}

// recorder stands in for xray's own socks inbound as the handoff sees it: it
// chooses the method for a SOCKS5 greeting, answers an IPv4 request with
// associateReply, tunnels a SOCKS4 CONNECT to dest, and keeps what each
// session sent.
type recorder struct {
	ln   net.Listener
	dest net.Addr // where a SOCKS4 CONNECT is tunnelled; nil when it is not

	mu  sync.Mutex
	got [][]byte
}

func newRecorder(t *testing.T) *recorder {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &recorder{ln: ln}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go r.take(conn)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return r
}

func (r *recorder) take(conn net.Conn) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(conn)
	said := readSome(br, 1)
	if said == nil {
		return
	}
	var request []byte
	switch said[0] {
	case 5:
		n := readSome(br, 1)
		if n == nil {
			return
		}
		said = append(append(said, n...), readSome(br, int(n[0]))...)
		conn.Write([]byte{5, 0})
		request = readSome(br, 10) // version, command, reserved, an IPv4 address and a port
		conn.Write(associateReply)
	case 4:
		request = readSome(br, 8) // command, a port, an address and the empty user id
		r.mu.Lock()
		dest := r.dest
		r.mu.Unlock()
		r.record(said, request, nil)
		if dest == nil {
			return
		}
		up, err := net.Dial("tcp", dest.String())
		if err != nil {
			return
		}
		defer up.Close()
		go func() {
			io.Copy(up, br)
			closeWrite(up)
		}()
		io.Copy(conn, up) // until the destination closes: the session ends with it
		return
	}
	rest, _ := io.ReadAll(br)
	r.record(said, request, rest)
}

// record keeps what one session sent.
func (r *recorder) record(parts ...[]byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.got = append(r.got, bytes.Join(parts, nil))
}

// readSome reads exactly n bytes, or nothing at all.
func readSome(br *bufio.Reader, n int) []byte {
	b := make([]byte, n)
	if _, err := io.ReadFull(br, b); err != nil {
		return nil
	}
	return b
}

func (r *recorder) addr() string { return r.ln.Addr().String() }

func (r *recorder) sessions() [][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([][]byte(nil), r.got...)
}

// shortClocks are the front's clocks as the tests run them: a silent tunnel
// is given up in a quarter of a second, a verdict lasts an hour.
var shortClocks = clocks{dial: 2 * time.Second, firstByte: 250 * time.Millisecond, client: 400 * time.Millisecond, flight: 3 * time.Second, blockedTTL: time.Hour}

// rig is a front between two stand-in inbounds, with its listeners up and
// its clocks shrunk.
type rig struct {
	t               *testing.T
	s               *Server
	ordinary, probe *inbound
	xraySocks       *recorder
	dir             string
	log             bytes.Buffer
	httpAddr        string
	socksAddr       string
	cancel          context.CancelFunc
	done            chan struct{}
}

func newRig(t *testing.T, behaviour func(string) act) *rig {
	t.Helper()
	return newRigWith(t, behaviour, shortClocks)
}

// newRigWith is newRig with the front's own clocks.
func newRigWith(t *testing.T, behaviour func(string) act, c clocks) *rig {
	t.Helper()
	direct, vpn := newEcho(t, "D:"), newEcho(t, "V:")
	xraySocks := newRecorder(t)
	r := &rig{t: t,
		ordinary:  newInbound(t, "ordinary", direct, behaviour),
		probe:     newInbound(t, "probe", vpn, func(string) act { return serve }),
		xraySocks: xraySocks,
		dir:       t.TempDir(),
	}
	httpLn, socksLn := listen(t), listen(t)
	r.httpAddr, r.socksAddr = httpLn.Addr().String(), socksLn.Addr().String()
	r.s = New(Options{
		RouterHTTPAddr: r.ordinary.addr(), ProbeAddr: r.probe.addr(), RouterSocksAddr: xraySocks.addr(),
		Hosts: filepath.Join(r.dir, "hosts"), Watch: filepath.Join(r.dir, "watch"), Log: &r.log,
	})
	r.s.clock = c
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel
	r.done = make(chan struct{})
	go func() { r.s.Serve(ctx, httpLn, socksLn); close(r.done) }()
	t.Cleanup(func() { cancel(); <-r.done })
	return r
}

func listen(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln
}

// connect opens a CONNECT through the front and returns the tunnel.
func (r *rig) connect(host string, port int) (net.Conn, *bufio.Reader) {
	r.t.Helper()
	return r.connectStatus(host, port, http.StatusOK)
}

// connectStatus opens a CONNECT that must be answered with status.
func (r *rig) connectStatus(host string, port int, status int) (net.Conn, *bufio.Reader) {
	r.t.Helper()
	conn, err := net.DialTimeout("tcp", r.httpAddr, 2*time.Second)
	if err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(5*time.Second + 2*shortClocks.firstByte))
	fmt.Fprintf(conn, "CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n\r\n", host, port, host, port)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != status {
		r.t.Fatalf("CONNECT %s answered %v, %v; want %d", host, resp, err, status)
	}
	return conn, br
}

// plain writes one plain http request to the front and returns what came
// back before the connection closed.
func (r *rig) plain(text string) (string, error) {
	r.t.Helper()
	conn, err := net.DialTimeout("tcp", r.httpAddr, 2*time.Second)
	if err != nil {
		r.t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, text); err != nil {
		return "", err
	}
	data, err := io.ReadAll(conn)
	return string(data), err
}

// ask writes a line into the tunnel and returns the line that came back.
func ask(conn net.Conn, br *bufio.Reader, text string) (string, error) {
	if _, err := io.WriteString(conn, text+"\n"); err != nil {
		return "", err
	}
	line, err := br.ReadString('\n')
	return strings.TrimSuffix(line, "\n"), err
}

// roundTrip opens a CONNECT, asks a line and closes: the answer names the
// path — D: the direct one, V: the VPN target.
func (r *rig) roundTrip(host string, text string) (string, error) {
	conn, br := r.connect(host, 443)
	defer conn.Close()
	return ask(conn, br, text)
}

const (
	blockedHost = "blocked.example.com"
	blocked     = blockedHost + ":443"
)

func TestADestinationTheDirectPathServesIsNotAskedAgainThroughTheVpn(t *testing.T) {
	r := newRig(t, func(string) act { return serve })
	if got, err := r.roundTrip("plain.example.com", "hello"); err != nil || got != "D:hello" {
		t.Fatalf("answer = %q, %v; want D:hello", got, err)
	}
	if n, _ := r.probe.askedFor("plain.example.com:443"); n != 0 {
		t.Errorf("the VPN target was asked %d times for a served destination", n)
	}
	if r.log.Len() != 0 {
		t.Errorf("a served destination printed %q", r.log.String())
	}
}

// The dial fails on the ordinary inbound: the same request lands through the
// VPN target, and the host rides it from now on without a new attempt.
func TestAFailedDialRidesTheVpnTargetInTheSameRequest(t *testing.T) {
	r := newRig(t, refusing(blockedHost))
	if got, err := r.roundTrip(blockedHost, "hello"); err != nil || got != "V:hello" {
		t.Fatalf("answer = %q, %v; want V:hello", got, err)
	}
	if got, err := r.roundTrip(blockedHost, "again"); err != nil || got != "V:again" {
		t.Fatalf("second answer = %q, %v; want V:again", got, err)
	}
	if n, _ := r.ordinary.askedFor(blocked); n != 1 {
		t.Errorf("the direct path was asked %d times, want the one that failed", n)
	}
	if n, _ := r.probe.askedFor(blocked); n != 2 {
		t.Errorf("the VPN target was asked %d times, want 2", n)
	}
	want(t, r.log.String(), "vpn-front: "+blockedHost+": напрямую не отвечает (не соединился с "+blocked+": status 503) — через VPN")
}

// The dial succeeds and the tunnel dies before it says a byte — the DPI's
// reset on the ClientHello: everything the client sent is replayed through
// the VPN target, and the client sees one connection.
func TestATunnelThatDiesBeforeItSpeaksIsReplayedThroughTheVpn(t *testing.T) {
	r := newRig(t, toHost(blockedHost, reset))
	if got, err := r.roundTrip(blockedHost, "hello"); err != nil || got != "V:hello" {
		t.Fatalf("answer = %q, %v; want V:hello", got, err)
	}
	if n, acts := r.probe.askedFor(blocked); n != 1 || len(acts) != 1 || acts[0] != serve {
		t.Errorf("the VPN target was asked %d times (%v), want one served tunnel", n, acts)
	}
	want(t, r.log.String(), blockedHost+": напрямую не отвечает (соединение оборвано) — через VPN")
}

// The tunnel stays silent after the client spoke — the DPI's drop: the
// first byte is waited for, then the VPN target is asked.
func TestASilentTunnelSwitchesAfterTheFirstByteTimeout(t *testing.T) {
	r := newRig(t, toHost(blockedHost, silent))
	start := time.Now()
	if got, err := r.roundTrip(blockedHost, "hello"); err != nil || got != "V:hello" {
		t.Fatalf("answer = %q, %v; want V:hello", got, err)
	}
	if took := time.Since(start); took < shortClocks.firstByte {
		t.Errorf("the switch came after %v, before the first byte ran out", took)
	}
	want(t, r.log.String(), blockedHost+": напрямую не отвечает (нет ответа) — через VPN")
}

// A client that says nothing proves nothing: its tunnel is relayed as it is,
// and nothing is recorded against the host.
func TestAClientThatSaysNothingProvesNothing(t *testing.T) {
	r := newRig(t, toHost(blockedHost, silent))
	conn, _ := r.connect(blockedHost, 443)
	time.Sleep(shortClocks.client + 300*time.Millisecond)
	conn.Close()
	if n, _ := r.probe.askedFor(blocked); n != 0 {
		t.Errorf("the VPN target was asked %d times for a client that proved nothing", n)
	}
	if r.log.Len() != 0 {
		t.Errorf("a client that said nothing printed %q", r.log.String())
	}
	// No verdict was kept: the next request leads a chain of its own.
	r.ordinary.behave(func(string) act { return serve })
	if got, err := r.roundTrip(blockedHost, "now"); err != nil || got != "D:now" {
		t.Fatalf("answer = %q, %v; want D:now", got, err)
	}
	if n, _ := r.ordinary.askedFor(blocked); n != 2 {
		t.Errorf("the direct path was asked %d times, want the silent one and the new chain", n)
	}
}

// Six connections to one blocked host at once: one chain runs, the direct
// path is asked once, and all six ride the VPN target.
func TestOneChainPerHostCarriesTheRequestsThatFollow(t *testing.T) {
	r := newRig(t, toHost(blockedHost, silent))
	const n = 6
	start := make(chan struct{})
	results := make(chan string, n)
	for range n {
		go func() {
			<-start
			got, err := r.roundTrip(blockedHost, "hello")
			if err != nil {
				got = "error: " + err.Error()
			}
			results <- got
		}()
	}
	close(start)
	for range n {
		if got := <-results; got != "V:hello" {
			t.Errorf("answer = %q, want V:hello", got)
		}
	}
	if got, _ := r.ordinary.askedFor(blocked); got != 1 {
		t.Errorf("the direct path was asked %d times, want one chain", got)
	}
	if got, _ := r.probe.askedFor(blocked); got != n {
		t.Errorf("the VPN target carried %d connections, want %d", got, n)
	}
}

// A follower that waited out a chain's whole budget leads nothing of its own
// and reads nothing of the chain until it resolves: it waits for the next
// one and follows the verdict when it comes.
func TestAFollowerOutwaitingAChainWaitsForTheNextOne(t *testing.T) {
	c := shortClocks
	c.flight = 50 * time.Millisecond
	r := newRigWith(t, func(string) act { return serve }, c)
	fl, leader := r.s.enter("x.example.com", false)
	if !leader {
		t.Fatal("no chain was started")
	}
	go func() { // the leader resolves within the follower's second budget
		time.Sleep(3 * c.flight / 2)
		r.s.leave("x.example.com", fl, viaVPN)
	}()
	tun, trial, got, err := r.s.open("x.example.com", "x.example.com:443")
	if err != nil || trial || got != nil {
		t.Fatalf("open = trial %v, chain %v, %v; want the VPN target without a chain", trial, got, err)
	}
	defer tun.conn.Close()
	if line, err := ask(tun.conn, tun.br, "late"); err != nil || line != "V:late" {
		t.Errorf("the follower's answer = %q, %v; want V:late", line, err)
	}
	if n, _ := r.ordinary.askedFor("x.example.com:443"); n != 0 {
		t.Errorf("the follower led a chain of its own while one was pending: the direct path was asked %d times", n)
	}
}

// Every way a host moves to the VPN leaves its line in the log — a request
// that followed a served chain and found the direct path refusing included.
func TestAFollowerRefusedDirectlyLogsTheMove(t *testing.T) {
	r := newRig(t, func(string) act { return serve })
	leader, _ := r.connect(blockedHost, 443) // its chain stays pending while it says nothing
	answers := make(chan string)
	go func() { // a second request joins the chain and waits for its verdict
		conn, br := r.connect(blockedHost, 443)
		got, _ := ask(conn, br, "second")
		answers <- got
	}()
	time.Sleep(50 * time.Millisecond)
	r.ordinary.behave(refusing(blockedHost))
	io.WriteString(leader, "first\n") // the direct path serves the leader: the chain resolves served
	select {
	case got := <-answers: // the follower takes the direct path, which refuses now
		if got != "V:second" {
			t.Fatalf("the follower's answer = %q; want V:second", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the follower got no answer")
	}
	if line := blockedHost + ": напрямую не отвечает ("; !strings.Contains(r.log.String(), line) {
		t.Errorf("the log does not carry %q:\n%s", line, r.log.String())
	}
}

// A client that says its words and half-closes still gets its request
// carried: the trial goes on without it, on the words it already sent.
func TestAClientThatHalfClosesStillGetsItsRequestCarried(t *testing.T) {
	r := newRig(t, toHost(blockedHost, silent))
	conn, _ := r.connect(blockedHost, 443)
	io.WriteString(conn, "hello\n")
	conn.(*net.TCPConn).CloseWrite()
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil || line != "V:hello\n" {
		t.Errorf("the answer to a half-closed client = %q, %v; want V:hello", line, err)
	}
}

// Served on the proof, the requests that waited take the direct path too,
// each with its own tunnel, and the VPN target is not asked.
func TestTheRequestsThatFollowAServedChainTakeTheDirectPath(t *testing.T) {
	r := newRig(t, func(string) act { return serve })
	const n = 4
	results := make(chan string, n)
	for range n {
		go func() {
			got, err := r.roundTrip("plain.example.com", "hi")
			if err != nil {
				got = "error: " + err.Error()
			}
			results <- got
		}()
	}
	for range n {
		if got := <-results; got != "D:hi" {
			t.Errorf("answer = %q, want D:hi", got)
		}
	}
	if got, _ := r.probe.askedFor("plain.example.com:443"); got != 0 {
		t.Errorf("the VPN target was asked %d times for a served destination", got)
	}
	if n, _ := r.ordinary.askedFor("plain.example.com:443"); n != 4 {
		t.Errorf("the direct path was asked %d times, want one tunnel per request", n)
	}
}

// A listed host is xray's alone: its failed dial is the client's failure,
// and the VPN target is not asked behind the hosts rule's back — a domain
// suffix, a network's address and all.
func TestAListedHostIsXRaysAlone(t *testing.T) {
	r := newRig(t, refusing(blockedHost, "listed.example.com", "203.0.113.9"))
	write(t, filepath.Join(r.dir, "hosts"), "listed.example.com\n203.0.113.0/24\n")
	for _, host := range []string{"listed.example.com", "deep.listed.example.com", "203.0.113.9"} {
		r.connectStatus(host, 443, http.StatusBadGateway)
	}
	for _, target := range []string{"listed.example.com:443", "deep.listed.example.com:443", "203.0.113.9:443"} {
		if n, _ := r.probe.askedFor(target); n != 0 {
			t.Errorf("the VPN target was asked %d times for the listed %s", n, target)
		}
	}
	// Not listed: the same refusal rides the VPN target.
	if got, err := r.roundTrip(blockedHost, "hello"); err != nil || got != "V:hello" {
		t.Fatalf("answer = %q, %v; want V:hello", got, err)
	}
}

// A "-domain" line in watch never rides the VPN, like a listed host.
func TestAWatchExclusionNeverRidesTheVpn(t *testing.T) {
	r := newRig(t, refusing(blockedHost))
	write(t, filepath.Join(r.dir, "watch"), "# exclusions\n-blocked.example.com\n-chatty.example.com\n")
	r.connectStatus(blockedHost, 443, http.StatusBadGateway)
	if n, _ := r.probe.askedFor(blocked); n != 0 {
		t.Errorf("the VPN target was asked %d times for an excluded host", n)
	}
	if !r.s.routes.pinned("sub.blocked.example.com") {
		t.Error("an exclusion does not cover subdomains")
	}
}

// The live files changed under the front: the next connection goes by the
// new ones, no restart.
func TestTheRoutesFollowTheLiveFiles(t *testing.T) {
	r := newRig(t, refusing(blockedHost))
	if got, err := r.roundTrip(blockedHost, "hello"); err != nil || got != "V:hello" {
		t.Fatalf("before the listing: %q, %v; want V:hello", got, err)
	}
	// Written in place, the way an editor does it.
	write(t, filepath.Join(r.dir, "hosts"), blockedHost+" # с 2026-12-22\n")
	r.connectStatus(blockedHost, 443, http.StatusBadGateway) // listed now: xray's refusal is final
	// Replaced by a rename, the way every command does it.
	writeRenamed(t, filepath.Join(r.dir, "hosts"), "other.example.com\n")
	// Unlisted again, and the host's verdict still stands: it rides the VPN
	// target, and the direct path is not asked again.
	if got, err := r.roundTrip(blockedHost, "again"); err != nil || got != "V:again" {
		t.Fatalf("unlisted again: %q, %v; want V:again", got, err)
	}
	// The first chain, and the listing's own attempt: nothing more.
	if n, _ := r.ordinary.askedFor(blocked); n != 2 {
		t.Errorf("the direct path was asked %d times, want the first chain and the listing's attempt", n)
	}
}

// A hosts list that could not be read for a moment is read again at the next
// request, the file unchanged: remembered as empty, it would have sent every
// listed host past xray's decision for as long as the file stood. A file
// that is not there is another matter: it is read once, until it appears.
func TestAHostsListThatFailedToLoadIsReadAgain(t *testing.T) {
	r := newRig(t, refusing(blockedHost, "listed.example.com"))
	hostsPath, watchPath := filepath.Join(r.dir, "hosts"), filepath.Join(r.dir, "watch")
	write(t, hostsPath, "listed.example.com\n")
	reads := map[string]int{}
	list := readList
	t.Cleanup(func() { readList = list })
	readList = func(path string) ([]string, error) {
		reads[path]++
		if path == hostsPath && reads[path] == 1 {
			return nil, fmt.Errorf("cannot read %s: too many open files", path)
		}
		return list(path)
	}
	if r.s.routes.pinned("listed.example.com") {
		t.Fatal("a host is pinned before its list was read")
	}
	if !r.s.routes.pinned("listed.example.com") {
		t.Fatal("the list that failed to load is not read again")
	}
	if reads[hostsPath] != 2 || reads[watchPath] != 1 {
		t.Errorf("hosts was read %d times and watch %d; want 2 and 1", reads[hostsPath], reads[watchPath])
	}
	// So the fallback stays off a listed host: xray's refusal is final.
	r.connectStatus("listed.example.com", 443, http.StatusBadGateway)
	if n, _ := r.probe.askedFor("listed.example.com:443"); n != 0 {
		t.Errorf("the VPN target was asked %d times for a listed host", n)
	}
}

// The verdict runs out: the direct path is measured again, and one that
// serves now carries the host back.
func TestTheVerdictRunsOutAndTheDirectPathIsMeasuredAgain(t *testing.T) {
	c := shortClocks
	c.blockedTTL = 300 * time.Millisecond
	r := newRigWith(t, refusing(blockedHost), c)
	if got, err := r.roundTrip(blockedHost, "hello"); err != nil || got != "V:hello" {
		t.Fatalf("answer = %q, %v; want V:hello", got, err)
	}
	time.Sleep(c.blockedTTL + 200*time.Millisecond)
	r.ordinary.behave(func(string) act { return serve })
	if got, err := r.roundTrip(blockedHost, "again"); err != nil || got != "D:again" {
		t.Fatalf("after the verdict ran out: %q, %v; want D:again", got, err)
	}
}

// An IP literal is never remembered: xray routes it by the name it sniffs,
// and that name may carry a pin the fallback would ride around.
func TestAnIpLiteralIsNeverRemembered(t *testing.T) {
	r := newRig(t, refusing("198.51.100.7"))
	for range 2 {
		if got, err := r.roundTrip("198.51.100.7", "hello"); err != nil || got != "V:hello" {
			t.Fatalf("answer = %q, %v; want V:hello", got, err)
		}
	}
	if n, _ := r.ordinary.askedFor("198.51.100.7:443"); n != 2 {
		t.Errorf("the direct path was asked %d times, want it measured on every request", n)
	}
}

// Nothing serves the destination: the client is refused, and the next
// request measures again instead of riding a target that refused it too.
func TestNothingServesTheDestination(t *testing.T) {
	r := newRig(t, refusing(blockedHost))
	r.probe.behave(func(string) act { return refuse })
	for range 2 {
		r.connectStatus(blockedHost, 443, http.StatusBadGateway)
	}
	if n, _ := r.ordinary.askedFor(blocked); n != 2 {
		t.Errorf("the direct path was asked %d times, want both requests to measure", n)
	}
	if r.log.Len() != 0 {
		t.Errorf("a destination nothing serves printed %q", r.log.String())
	}
}

// A target that served a host and then refuses it: the host stops riding it.
func TestATargetThatStopsServingLosesTheHost(t *testing.T) {
	r := newRig(t, refusing(blockedHost))
	if got, err := r.roundTrip(blockedHost, "hello"); err != nil || got != "V:hello" {
		t.Fatalf("answer = %q, %v; want V:hello", got, err)
	}
	r.probe.behave(func(string) act { return refuse })
	r.connectStatus(blockedHost, 443, http.StatusBadGateway)
	r.probe.behave(func(string) act { return serve })
	if got, err := r.roundTrip(blockedHost, "again"); err != nil || got != "V:again" {
		t.Fatalf("answer = %q, %v; want V:again", got, err)
	}
	if n, _ := r.ordinary.askedFor(blocked); n != 2 {
		t.Errorf("the direct path was asked %d times, want the chain that measured again", n)
	}
}

// A plain http request reaches its server in origin form, and one the direct
// path refused is sent again through the VPN target; a POST never is.
func TestAPlainHttpRequestIsRewrittenAndMayBeSentAgain(t *testing.T) {
	const postHost = "posting.example.com"
	direct, vpn := newWebServer(t, "D"), newWebServer(t, "V")
	r := newRig(t, func(host string) act {
		switch host {
		case blockedHost:
			return refuse
		case postHost:
			return reset // the line dies before the server speaks
		}
		return serve
	})
	r.ordinary.mu.Lock()
	r.ordinary.dest = direct.ln.Addr()
	r.ordinary.mu.Unlock()
	r.probe.mu.Lock()
	r.probe.dest = vpn.ln.Addr()
	r.probe.mu.Unlock()

	raw := r.plain
	plain := "GET http://plain.example.com/p?q=1 HTTP/1.1\r\nHost: plain.example.com\r\nConnection: close\r\n\r\n"
	if got, err := raw(plain); err != nil || !strings.HasSuffix(got, "ORIGIN-D\n") {
		t.Fatalf("plain GET = %q, %v; want ORIGIN-D", got, err)
	}
	if heads := direct.heads(); len(heads) != 1 || !bytes.HasPrefix(heads[0], []byte("GET /p?q=1 HTTP/1.1\r\n")) ||
		!bytes.Contains(heads[0], []byte("Host: plain.example.com\r\n")) || bytes.Contains(heads[0], []byte("http://")) ||
		bytes.Count(heads[0], []byte("Host:")) != 1 {
		t.Errorf("the server was sent %q, want the request in origin form with the one Host the client sent", heads)
	}
	// HTTP/1.0 without a Host: the server gets one.
	if got, err := raw("GET http://plain.example.com/ HTTP/1.0\r\n\r\n"); err != nil || !strings.HasSuffix(got, "ORIGIN-D\n") {
		t.Fatalf("HTTP/1.0 GET = %q, %v; want ORIGIN-D", got, err)
	}
	if heads := direct.heads(); len(heads) != 2 || bytes.Count(heads[1], []byte("Host:")) != 1 {
		t.Errorf("the server was sent %q, want a Host header added", heads)
	}
	// Refused on the direct path: the same GET through the VPN target.
	if got, err := raw("GET http://" + blockedHost + "/x HTTP/1.1\r\nHost: " + blockedHost + "\r\n\r\n"); err != nil || !strings.HasSuffix(got, "ORIGIN-V\n") {
		t.Fatalf("refused GET = %q, %v; want ORIGIN-V", got, err)
	}
	if heads := vpn.heads(); len(heads) != 1 || !bytes.HasPrefix(heads[0], []byte("GET /x HTTP/1.1\r\n")) {
		t.Errorf("the VPN target's server was sent %q, want the request replayed", heads)
	}
	// A POST is never sent twice: the failure answers with a refusal and ends
	// the connection, and only the verdict is kept — the host rides the VPN
	// target from now on.
	if got, _ := raw("POST http://" + postHost + "/ HTTP/1.1\r\nHost: " + postHost + "\r\nContent-Length: 2\r\n\r\nhi"); !strings.HasPrefix(got, "HTTP/1.1 502 ") {
		t.Fatalf("POST = %q; want the connection answered with a refusal", got)
	}
	if heads := vpn.heads(); len(heads) != 1 {
		t.Errorf("the VPN target's server was sent %d requests, want the POST not replayed", len(heads))
	}
	if got, err := raw("GET http://" + postHost + "/later HTTP/1.1\r\nHost: " + postHost + "\r\n\r\n"); err != nil || !strings.HasSuffix(got, "ORIGIN-V\n") {
		t.Fatalf("a GET after the POST = %q, %v; want ORIGIN-V: the verdict was kept", got, err)
	}
	// Another host is not affected by the verdicts.
	if got, err := raw(plain); err != nil || !strings.HasSuffix(got, "ORIGIN-D\n") {
		t.Fatalf("a GET to another host = %q, %v; want ORIGIN-D", got, err)
	}
}

// A POST is not judged by silence. The server may still be reading the body
// it was sent, the request cannot be asked again, and only a tunnel that
// dies is a failure of the path.
func TestASlowPostIsLeftAlone(t *testing.T) {
	const slowHost = "slow.example.com"
	slow := newWebServer(t, "S")
	slow.delay = 3 * shortClocks.firstByte // well past the silence rule
	r := newRig(t, func(string) act { return serve })
	r.ordinary.mu.Lock()
	r.ordinary.dest = slow.ln.Addr()
	r.ordinary.mu.Unlock()
	got, err := r.plain("POST http://" + slowHost + "/upload HTTP/1.1\r\nHost: " + slowHost + "\r\nContent-Length: 0\r\n\r\n")
	if err != nil || !strings.HasSuffix(got, "ORIGIN-S\n") {
		t.Fatalf("a slow POST = %q, %v; want ORIGIN-S", got, err)
	}
	if n, _ := r.probe.askedFor(slowHost + ":80"); n != 0 {
		t.Errorf("the VPN target was asked %d times for a server that was only slow", n)
	}
}

// A plain http connection carries one request. Whatever the client asked
// for, the server gets `Connection: close`: a client that reuses the proxy
// connection for another host opens a new one instead of sending its request
// to this request's origin.
func TestAPlainHttpRequestIsTheOneOfItsConnection(t *testing.T) {
	direct := newWebServer(t, "D")
	r := newRig(t, func(string) act { return serve })
	r.ordinary.mu.Lock()
	r.ordinary.dest = direct.ln.Addr()
	r.ordinary.mu.Unlock()
	got, err := r.plain("GET http://one.example.com/ HTTP/1.1\r\nHost: one.example.com\r\nConnection: keep-alive\r\nProxy-Connection: keep-alive\r\n\r\n")
	if err != nil || !strings.HasSuffix(got, "ORIGIN-D\n") {
		t.Fatalf("a keep-alive GET = %q, %v; want ORIGIN-D", got, err)
	}
	if heads := direct.heads(); len(heads) != 1 || !bytes.Contains(heads[0], []byte("\r\nConnection: close\r\n")) || strings.Count(string(heads[0]), "onnection:") != 1 {
		t.Errorf("the server was sent %q, want one Connection header, and it close", heads)
	}
}

// The front and xray decide by the same name: the Host of a plain http
// request is the authority of its request-target, whatever header the client
// sent.
func TestAPlainHttpHostIsTheRequestsTarget(t *testing.T) {
	direct := newWebServer(t, "D")
	r := newRig(t, func(string) act { return serve })
	r.ordinary.mu.Lock()
	r.ordinary.dest = direct.ln.Addr()
	r.ordinary.mu.Unlock()
	r.plain("GET http://outer.example.com/p HTTP/1.1\r\nHost: inner.example.com\r\n\r\n")
	if heads := direct.heads(); len(heads) != 1 || !bytes.HasPrefix(heads[0], []byte("GET /p HTTP/1.1\r\nHost: outer.example.com\r\n")) || bytes.Contains(heads[0], []byte("inner")) {
		t.Errorf("the server was sent %q, want the Host of the request-target and not the client's", heads)
	}
}

// A plain http request neither path serves is answered with a refusal, not
// closed without a word.
func TestAPlainHttpRequestNothingServesIsRefused(t *testing.T) {
	r := newRig(t, toHost(blockedHost, reset))
	r.probe.behave(func(string) act { return refuse })
	got, err := r.plain("GET http://" + blockedHost + "/x HTTP/1.1\r\nHost: " + blockedHost + "\r\n\r\n")
	if err != nil || !strings.HasPrefix(got, "HTTP/1.1 502 ") {
		t.Errorf("a GET nothing serves = %q, %v; want 502", got, err)
	}
}

// What follows the head of a plain http request is nobody's to ask again: a
// request pipelined behind it is not replayed through the VPN target when
// the first one's line stays silent.
func TestAPipelinedRequestIsNotReplayed(t *testing.T) {
	vpn := newWebServer(t, "V")
	r := newRig(t, toHost("pipe.example.com", silent))
	r.probe.mu.Lock()
	r.probe.dest = vpn.ln.Addr()
	r.probe.mu.Unlock()
	conn, err := net.DialTimeout("tcp", r.httpAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(conn, "GET http://pipe.example.com/ HTTP/1.1\r\nHost: pipe.example.com\r\n\r\n"+
		"POST http://pipe.example.com/ HTTP/1.1\r\nHost: pipe.example.com\r\nContent-Length: 2\r\n\r\nhi")
	time.Sleep(3 * shortClocks.firstByte) // past the silence rule
	if heads := vpn.heads(); len(heads) != 0 {
		t.Errorf("the VPN target's server was sent %q, want nothing: a pipelined request is not asked again", heads)
	}
	if n, _ := r.probe.askedFor("pipe.example.com:80"); n != 0 {
		t.Errorf("the VPN target was asked %d times", n)
	}
}

// A request head too long to be read is refused with a status, not closed
// without a word.
func TestAHeadTooLongIsRefusedWithAStatus(t *testing.T) {
	r := newRig(t, func(string) act { return serve })
	for _, raw := range []string{
		"GET /" + strings.Repeat("a", 66<<10) + " HTTP/1.1\r\n\r\n",                                  // one line past the buffer
		"GET http://plain.example.com/ HTTP/1.1\r\n" + strings.Repeat("X-Pad: 0\r\n", 6800) + "\r\n", // a head past the cap
	} {
		conn, err := net.DialTimeout("tcp", r.httpAddr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.WriteString(conn, raw); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		conn.Close()
		if err != nil || resp.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
			t.Errorf("a head of %d bytes answered %v, %v; want 431", len(raw), resp, err)
		}
	}
}

// A request the proxy cannot read is refused, not relayed.
func TestARequestThatIsNotAProxyRequestIsRefused(t *testing.T) {
	r := newRig(t, func(string) act { return serve })
	for _, raw := range []string{
		"GET / HTTP/1.1\r\nHost: plain.example.com\r\n\r\n",                          // origin form: not a proxy request
		"GET https://plain.example.com/ HTTP/1.1\r\nHost: plain.example.com\r\n\r\n", // TLS goes through a CONNECT
		"CONNECT plain.example.com HTTP/1.1\r\n\r\n",                                 // no port
		"NONSENSE\r\n\r\n",
	} {
		conn, err := net.DialTimeout("tcp", r.httpAddr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		io.WriteString(conn, raw)
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		conn.Close()
		if err != nil || resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%q answered %v, %v; want 400", strings.SplitN(raw, "\r\n", 2)[0], resp, err)
		}
	}
}

// socksRaw writes the pieces of one socks session and closes, as a client of
// a handed-over session does.
func (r *rig) socksRaw(pieces ...[]byte) {
	conn, err := net.DialTimeout("tcp", r.socksAddr, 2*time.Second)
	if err != nil {
		return
	}
	defer conn.Close()
	for _, p := range pieces {
		if _, err := conn.Write(p); err != nil {
			return
		}
	}
}

// sessionsWithin waits for n sessions to be recorded.
func (r *recorder) sessionsWithin(t *testing.T, n int) [][]byte {
	t.Helper()
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
		if got := r.sessions(); len(got) >= n {
			return got
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("xray's socks inbound got %d sessions, want %d", len(r.sessions()), n)
	return nil
}

// socks dials the front's socks inbound, writes greeting and request and
// returns the method reply and the ten bytes of the request reply.
func (r *rig) socks(greeting, request []byte) ([]byte, []byte) {
	r.t.Helper()
	conn, err := net.DialTimeout("tcp", r.socksAddr, 2*time.Second)
	if err != nil {
		r.t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	conn.Write(greeting)
	method := make([]byte, 2)
	if _, err := io.ReadFull(conn, method); err != nil {
		r.t.Fatal(err)
	}
	conn.Write(request)
	reply := make([]byte, 10)
	if _, err := io.ReadFull(conn, reply); err != nil {
		r.t.Fatal(err)
	}
	return method, reply
}

// SOCKS5 CONNECT is carried the way an http one is: a dial the direct path
// refused lands on the VPN target behind the same success reply.
func TestSocksConnectIsCarriedLikeAnHttpOne(t *testing.T) {
	r := newRig(t, refusing(blockedHost))
	request := append([]byte{5, 1, 0, 3, byte(len(blockedHost))}, blockedHost...)
	method, reply := r.socks([]byte{5, 1, 0}, binary.BigEndian.AppendUint16(request, 443))
	if !bytes.Equal(method, []byte{5, 0}) || !bytes.Equal(reply, socksReplyOK) {
		t.Fatalf("socks replies = %x, %x; want method 0 and success", method, reply)
	}
	if n, _ := r.probe.askedFor(blocked); n != 1 {
		t.Errorf("the VPN target was asked %d times, want 1", n)
	}
}

// The rest of socks goes to xray's own socks inbound: SOCKS4 whole, a SOCKS5
// BIND or UDP ASSOCIATE with what followed the greeting. The front answered
// that greeting itself, so xray's answer to it is not relayed: the client
// hears one choice of method, then the reply to its request and nothing
// before it.
func TestTheRestOfSocksIsHandedToXray(t *testing.T) {
	r := newRig(t, func(string) act { return serve })
	greeting := []byte{5, 1, 0}
	associate := []byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}
	method, reply := r.socks(greeting, associate)
	if !bytes.Equal(method, []byte{5, 0}) || !bytes.Equal(reply, associateReply) {
		t.Errorf("UDP ASSOCIATE: method %x, reply %x; want 0500, then xray's reply %x alone", method, reply, associateReply)
	}
	socks4 := []byte{4, 1, 0, 80, 7, 7, 7, 7, 0}
	r.socksRaw(socks4) // a session written and closed by its client
	sessions := r.xraySocks.sessionsWithin(r.t, 2)
	want := [][]byte{append(append([]byte{}, greeting...), associate...), socks4}
	for i, s := range want {
		if !bytes.Equal(sessions[i], s) {
			t.Errorf("xray's socks inbound got %x for session %d, want %x", sessions[i], i, s)
		}
	}
}

// A handed-over SOCKS4 session is not held to the head's deadline: a server
// that speaks after it still reaches the client.
func TestASocks4SessionOutlivesTheHeadDeadline(t *testing.T) {
	r := newRig(t, func(string) act { return serve })
	late := newLateEcho(t, 3*shortClocks.firstByte)
	r.xraySocks.mu.Lock()
	r.xraySocks.dest = late
	r.xraySocks.mu.Unlock()
	port := late.(*net.TCPAddr).Port
	conn, err := net.DialTimeout("tcp", r.socksAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	request := []byte{4, 1, byte(port >> 8), byte(port), 127, 0, 0, 1, 0}
	if _, err := conn.Write(request); err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(conn)
	if err != nil || string(data) != "LATE\n" {
		t.Errorf("a SOCKS4 session to a slow server = %q, %v; want LATE", data, err)
	}
	if got := r.xraySocks.sessionsWithin(t, 1); !bytes.Equal(got[0], request) {
		t.Errorf("xray's socks inbound got %x, want the SOCKS4 request %x", got[0], request)
	}
}

// newLateEcho is a destination that speaks only after wait.
func newLateEcho(t *testing.T, wait time.Duration) net.Addr {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				time.Sleep(wait)
				io.WriteString(conn, "LATE\n")
			}()
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return ln.Addr()
}

// SOCKS5 CONNECT to a destination nothing serves: the reply is a failure.
func TestSocksConnectToADestinationNothingServesFails(t *testing.T) {
	r := newRig(t, refusing("198.51.100.7"))
	r.probe.behave(func(string) act { return refuse })
	request := append([]byte{5, 1, 0, 1, 198, 51, 100, 7}, 0x01, 0xbb)
	method, reply := r.socks([]byte{5, 1, 0}, request)
	if !bytes.Equal(method, []byte{5, 0}) || !bytes.Equal(reply, socksReplyFail) {
		t.Errorf("socks replies = %x, %x; want method 0 and a failure", method, reply)
	}
}

// refusing makes the inbound refuse the named hosts and serve the rest.
func refusing(hosts ...string) func(string) act {
	return acting(func(host string) bool { return contains(hosts, host) }, refuse)
}

// toHost makes the inbound do a to host and serve the rest.
func toHost(host string, a act) func(string) act {
	return acting(func(h string) bool { return h == host }, a)
}

// acting makes the inbound do a to the hosts blocked names and serve the rest.
func acting(blocked func(string) bool, a act) func(string) act {
	return func(host string) act {
		if blocked(host) {
			return a
		}
		return serve
	}
}

// contains reports whether s is one of list or a subdomain of one, the way
// the hosts list covers a domain.
func contains(list []string, s string) bool {
	return hosts.Covers(list, s)
}

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// writeRenamed replaces path the way the live files are written: a new file
// renamed over the old one.
func writeRenamed(t *testing.T, path, text string) {
	t.Helper()
	tmp := path + ".tmp"
	write(t, tmp, text)
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
}

func want(t *testing.T, got, text string) {
	t.Helper()
	if !strings.Contains(got, text) {
		t.Errorf("output does not carry %q:\n%s", text, got)
	}
}
