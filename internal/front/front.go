// Package front is the proxy the machine talks to: the http and socks
// inbounds on the client ports. xray stays behind it and keeps every routing
// decision — the hosts list, the domain pins, the balancer; the front adds
// the one thing xray cannot do, a failover per request. A destination that is
// not listed goes to xray's ordinary inbound first, the direct path; when
// that path does not serve it — the dial fails, or the tunnel dies or stays
// silent after the client spoke — the same request is asked again through
// probe-in, the VPN target, with everything the client sent replayed. The
// client sees one connection.
//
// One chain at a time per host: while the first request to a host is being
// proved, the others wait for its verdict and follow it, so a browser opening
// six connections to a blocked site makes one attempt at the direct path, not
// six, and all six ride the same target. A host the direct path failed rides
// the VPN target for a while without a new attempt; by then vpn-sense has
// usually flipped it into the hosts list, and the front stops deciding for it.
// The front writes nothing in the live directory and takes no lock: it reads
// hosts and watch, which every writer replaces by rename.
package front

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/hosts"
)

const (
	// maxBlocked bounds the hosts remembered; past it the expired go first.
	maxBlocked = 4096

	// maxJoins is how many finished chains a request may wait out before it
	// runs one of its own: a chain whose client left proves nothing, and a
	// request must not wait forever behind a run of those.
	maxJoins = 2

	// replayCap bounds what a trial keeps for the replay: a client that sends
	// more than this before the server speaks has committed its connection to
	// the direct path.
	replayCap = 64 << 10

	// headCap bounds one http request head.
	headCap = 64 << 10

	// listenWait is how long the front keeps trying its ports: at an upgrade
	// the xray that ran on them before lets go when Apply restarts it.
	listenWait = time.Minute

	// chunk is one relay buffer.
	chunk = 32 << 10
)

// clocks are the waits of one front; a server carries its own, and tests
// shrink them.
type clocks struct {
	// blockedTTL is how long a host the direct path did not serve rides the
	// VPN target before the direct path is tried again: long enough to carry
	// a browsing session past its first page, short enough that a block lifted
	// is noticed within it.
	blockedTTL time.Duration

	// dial bounds the CONNECT exchange with an xray inbound: xray answers
	// once its own dial is done or has failed, so a destination that cannot
	// be reached directly costs the client no more than this.
	dial time.Duration

	// firstByte is how long a direct tunnel gets to speak once the client
	// did: a TLS server answers a ClientHello in a round trip, and a DPI that
	// drops the handshake leaves silence.
	firstByte time.Duration

	// client is how long a tunnel waits for the client's first bytes before
	// the verdict is given up: a client that sends nothing proves nothing,
	// and its connection is relayed as it is. It bounds the request head too.
	client time.Duration

	// flight bounds the wait for a pending chain of the same host: past a
	// whole chain's budget, a request leads its own.
	flight time.Duration
}

func defaultClocks() clocks {
	return clocks{blockedTTL: 15 * time.Minute, dial: 4 * time.Second, firstByte: 3 * time.Second, client: 15 * time.Second, flight: 30 * time.Second}
}

// listenPause is the pause between two attempts at a busy port.
const listenPause = time.Second

// Options are the addresses and the files of one front.
type Options struct {
	HTTPAddr, SocksAddr string // the front's client inbounds
	RouterHTTPAddr      string // xray's ordinary http inbound: the direct path, and the hosts rule
	RouterSocksAddr     string // xray's socks inbound: the sessions the front hands over
	ProbeAddr           string // probe-in: everything through it rides the VPN target
	Hosts, Watch        string // the live hosts list and watch file
	Log                 io.Writer
}

// Live is the front of the live directory (or of a sandbox, through appdir).
func Live(paths *appdir.Paths) Options {
	return Options{
		HTTPAddr:        appdir.HTTPAddress(),
		SocksAddr:       appdir.SocksAddress(),
		RouterHTTPAddr:  appdir.RouterHTTPAddress(),
		RouterSocksAddr: appdir.RouterSocksAddress(),
		ProbeAddr:       appdir.ProbeAddress(),
		Hosts:           paths.Hosts,
		Watch:           paths.Watch,
		Log:             os.Stdout,
	}
}

type Server struct {
	o       Options
	clock   clocks
	routes  *routes
	logMu   sync.Mutex
	mu      sync.Mutex
	blocked map[string]time.Time // host → rides the VPN target until
	flights map[string]*flight
}

// New is a front on o. A nil Log discards the lines.
func New(o Options) *Server {
	if o.Log == nil {
		o.Log = io.Discard
	}
	return &Server{o: o, clock: defaultClocks(), routes: newRoutes(o.Hosts, o.Watch),
		blocked: map[string]time.Time{}, flights: map[string]*flight{}}
}

// ListenAndServe serves until ctx is done. The ports are waited for: at an
// upgrade the xray that ran on them before lets go when Apply restarts it.
func (s *Server) ListenAndServe(ctx context.Context) error {
	var listeners []net.Listener
	defer func() {
		for _, ln := range listeners {
			ln.Close()
		}
	}()
	for _, addr := range []string{s.o.HTTPAddr, s.o.SocksAddr} {
		ln, err := s.listen(addr)
		if err != nil {
			return err
		}
		listeners = append(listeners, ln)
	}
	s.printf("слушаю %s (http), %s (socks); роутер %s, probe-in %s",
		s.o.HTTPAddr, s.o.SocksAddr, s.o.RouterHTTPAddr, s.o.ProbeAddr)
	return s.Serve(ctx, listeners[0], listeners[1])
}

// listen takes one port, waiting out the one xray still holds.
func (s *Server) listen(addr string) (net.Listener, error) {
	deadline := time.Now().Add(listenWait)
	var last error
	for {
		ln, err := net.Listen("tcp", addr)
		if err == nil {
			return ln, nil
		}
		if last == nil {
			s.printf("порт %s занят — жду, пока его отпустят", addr)
		}
		last = err
		if !time.Now().Before(deadline) {
			return nil, err
		}
		time.Sleep(listenPause)
	}
}

// Serve handles the connections of the two listeners until ctx is done.
func (s *Server) Serve(ctx context.Context, httpLn, socksLn net.Listener) error {
	go func() {
		<-ctx.Done()
		httpLn.Close()
		socksLn.Close()
	}()
	done := make(chan struct{})
	go func() { s.serve(httpLn, s.httpConn); close(done) }()
	s.serve(socksLn, s.socksConn)
	<-done
	return nil
}

// serve accepts connections until the listener closes. An accept that fails
// for a moment — too many open files — is waited out, not fatal: every
// proxied connection of the machine goes through here.
func (s *Server) serve(ln net.Listener, handle func(net.Conn)) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			s.printf("приём соединения: %v", err)
			time.Sleep(50 * time.Millisecond)
			continue
		}
		go func() {
			// A panic in one connection must not take the machine's proxy
			// down with it.
			defer func() {
				if r := recover(); r != nil {
					s.printf("соединение оборвано ошибкой: %v", r)
				}
			}()
			handle(conn)
		}()
	}
}

func (s *Server) printf(format string, args ...any) {
	s.logMu.Lock()
	defer s.logMu.Unlock()
	fmt.Fprintf(s.o.Log, "vpn-front: "+format+"\n", args...)
}

// routes is what the live files say about a destination: the hosts list,
// whose decision is xray's alone, and the exclusions of watch, which never
// ride the VPN. Re-read when a file changed; the writers replace files by
// rename, so a reader sees the old one or the new one, never a half.
type routes struct {
	hostsPath, watchPath string

	mu    sync.Mutex
	hosts os.FileInfo
	watch os.FileInfo
	// failed marks a file whose last read failed for a moment: it is read
	// again at the next request, unchanged as it is.
	hostsFailed, watchFailed bool
	read                     bool
	listed                   []string       // the domain suffixes of hosts
	nets                     []netip.Prefix // the IP networks of hosts
	never                    []string       // the "-domain" exclusions of watch
}

func newRoutes(hostsPath, watchPath string) *routes {
	return &routes{hostsPath: hostsPath, watchPath: watchPath}
}

// pinned reports whether the destination is xray's alone: listed in hosts —
// its domain suffixes or IP networks — or excluded in watch with "-domain".
// A fallback would ride around a domain pin, or the user's "-domain".
func (r *routes) pinned(host string) bool {
	r.refresh()
	r.mu.Lock()
	defer r.mu.Unlock()
	if hosts.Covers(r.listed, host) || hosts.Covers(r.never, host) {
		return true
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		for _, n := range r.nets {
			if n.Contains(addr) {
				return true
			}
		}
	}
	return false
}

// readList reads a live list. A variable: tests make it fail once.
var readList = hosts.Read

// refresh re-reads the files that changed. A file that cannot be read keeps
// the previous routes and is read again at the next request, the file
// changed or not: remembered as empty, it would have sent every listed host
// past xray's decision for as long as the file stood.
func (r *routes) refresh() {
	hostsInfo, _ := os.Stat(r.hostsPath)
	watchInfo, _ := os.Stat(r.watchPath)
	r.mu.Lock()
	defer r.mu.Unlock()
	hostsSame := r.read && !r.hostsFailed && sameFile(r.hosts, hostsInfo)
	watchSame := r.read && !r.watchFailed && sameFile(r.watch, watchInfo)
	if hostsSame && watchSame {
		return
	}
	if !hostsSame {
		r.hostsFailed = false
		switch entries, err := readList(r.hostsPath); {
		case errors.Is(err, fs.ErrNotExist):
			r.hosts, r.listed, r.nets = nil, nil, nil
		case err != nil:
			r.hostsFailed = true
		default:
			r.hosts, r.listed, r.nets = hostsInfo, nil, nil
			domains, ips, _ := hosts.Classify(entries)
			for _, d := range domains {
				r.listed = append(r.listed, d)
			}
			for _, ip := range ips {
				if n, err := netip.ParsePrefix(ip); err == nil {
					r.nets = append(r.nets, n)
				}
			}
		}
	}
	if !watchSame {
		r.watchFailed = false
		switch entries, err := readList(r.watchPath); {
		case errors.Is(err, fs.ErrNotExist):
			r.watch, r.never = nil, nil
		case err != nil:
			r.watchFailed = true
		default:
			r.watch, r.never = watchInfo, nil
			for _, e := range entries {
				if rest, ok := strings.CutPrefix(e, "-"); ok {
					if domains, _, rejected := hosts.Classify([]string{rest}); len(rejected) == 0 {
						r.never = append(r.never, domains...)
					}
				}
			}
		}
	}
	r.read = true
}

// sameFile reports whether two stat results name the same file unchanged, a
// missing one included: a renamed-in replacement is another file, and an
// editor that rewrites in place changes the size or the time.
func sameFile(a, b os.FileInfo) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return os.SameFile(a, b) && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime())
}

type verdict uint8

const (
	noVerdict verdict = iota // nothing proved: the client said nothing, or left, or nothing serves the host
	served                   // the direct path served the destination
	viaVPN                   // it did not, and the VPN target did
)

// flight is one chain in progress for a host: the first request proves the
// direct path, the others wait on it.
type flight struct {
	done chan struct{}
	v    verdict
}

func (f *flight) resolve(v verdict) {
	f.v = v
	close(f.done)
}

// enter joins the pending chain of host, or starts one: leader says which.
// force starts one whatever is pending.
func (s *Server) enter(host string, force bool) (fl *flight, leader bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !force {
		if fl, ok := s.flights[host]; ok {
			return fl, false
		}
	}
	fl = &flight{done: make(chan struct{})}
	s.flights[host] = fl
	return fl, true
}

// leave resolves the chain of host with what it found and records it.
func (s *Server) leave(host string, fl *flight, v verdict) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.flights[host] == fl {
		delete(s.flights, host)
	}
	fl.resolve(v)
	if v == viaVPN {
		s.blockLocked(host)
	}
}

// rides reports whether the host is known to need the VPN target.
func (s *Server) rides(host string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	until, ok := s.blocked[host]
	return ok && time.Now().Before(until)
}

// block makes the host ride the VPN target for its TTL. An IP literal is
// never blocked: xray routes it by the name it sniffs, and that name may
// carry a pin the fallback would ride around.
func (s *Server) block(host string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.blockLocked(host)
}

func (s *Server) blockLocked(host string) {
	if _, err := netip.ParseAddr(host); err == nil {
		return
	}
	if len(s.blocked) >= maxBlocked {
		now := time.Now()
		for h, until := range s.blocked {
			if now.Before(until) {
				continue
			}
			delete(s.blocked, h)
		}
		if len(s.blocked) >= maxBlocked {
			s.blocked = map[string]time.Time{}
		}
	}
	s.blocked[host] = time.Now().Add(s.clock.blockedTTL)
}

// unblock makes the next request measure the host again: the VPN target does
// not serve it either.
func (s *Server) unblock(host string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.blocked, host)
}

// tunnel is an established connection to a destination through one of xray's
// inbounds: a raw pipe from the reply on.
type tunnel struct {
	conn net.Conn
	br   *bufio.Reader
}

// connectError says why an inbound gave no tunnel: it did not answer at all,
// or answered that its own dial failed.
type connectError struct {
	target string
	err    error
	xray   bool // the inbound itself did not answer
}

func (e *connectError) Error() string {
	if e.xray {
		return "xray не отвечает: " + e.err.Error()
	}
	return "не соединился с " + e.target + ": " + e.err.Error()
}

func (e *connectError) Unwrap() error { return e.err }

// connect asks the inbound for a tunnel to target. xray answers once its own
// dial is done or has failed: anything but its 200 is a path that does not
// serve the destination.
func (s *Server) connect(inbound, target string) (*tunnel, error) {
	conn, err := net.DialTimeout("tcp", inbound, s.clock.dial)
	if err != nil {
		return nil, &connectError{target: target, err: err, xray: true}
	}
	conn.SetDeadline(time.Now().Add(s.clock.dial))
	br := bufio.NewReader(conn)
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	resp, err := http.ReadResponse(br, nil)
	if err == nil && resp.StatusCode != http.StatusOK {
		err = fmt.Errorf("status %d", resp.StatusCode)
	}
	if err != nil {
		conn.Close()
		return nil, &connectError{target: target, err: err}
	}
	conn.SetDeadline(time.Time{})
	return &tunnel{conn: conn, br: br}, nil
}

// open returns a tunnel to target for host. A tunnel through the ordinary
// inbound is on trial — trial says so — and fl is the chain the caller
// resolves when the trial ends: nil for a request that only follows one, or
// that rides the VPN target outright.
func (s *Server) open(host, target string) (tun *tunnel, trial bool, fl *flight, err error) {
	if s.routes.pinned(host) {
		tun, err := s.connect(s.o.RouterHTTPAddr, target)
		return tun, false, nil, err
	}
	if s.rides(host) {
		tun, err = s.connect(s.o.ProbeAddr, target)
		if err != nil {
			s.unblock(host)
		}
		return tun, false, nil, err
	}
	var leader bool
	for joins := 0; ; joins++ {
		if fl, leader = s.enter(host, joins >= maxJoins); leader {
			break
		}
		select {
		case <-fl.done:
		case <-time.After(s.clock.flight):
			// Still pending: the next chain is waited for, or led. Nothing of
			// it is read here — its verdict is written when it resolves.
			continue
		}
		switch fl.v {
		case viaVPN:
			tun, err = s.connect(s.o.ProbeAddr, target)
			if err != nil {
				s.unblock(host)
			}
			return tun, false, nil, err
		case served:
			// The chain just proved the direct path: this request takes it
			// without a chain of its own, and still on trial.
			tun, err = s.connect(s.o.RouterHTTPAddr, target)
			if err == nil {
				return tun, true, nil, nil
			}
			s.block(host)
			why := err
			tun, err = s.connect(s.o.ProbeAddr, target)
			if err == nil {
				s.printf("%s: напрямую не отвечает (%v) — через VPN", host, why)
			}
			return tun, false, nil, err
		}
		// Nothing proved: the next chain is waited for, or led.
	}
	tun, err = s.connect(s.o.RouterHTTPAddr, target)
	if err == nil {
		return tun, true, fl, nil
	}
	why := err
	vpn, verr := s.connect(s.o.ProbeAddr, target)
	if verr != nil {
		s.leave(host, fl, noVerdict)
		return nil, false, nil, verr
	}
	s.leave(host, fl, viaVPN)
	s.printf("%s: напрямую не отвечает (%v) — через VPN", host, why)
	return vpn, false, nil, nil
}

// tunnel carries one CONNECT: the tunnel is opened, the client is answered,
// and whatever follows is relayed. reply is nil for a plain http request,
// whose head is sent instead, with the body it declared in body: what the
// client says beyond it is a request pipelined behind the first.
func (s *Server) tunnel(client net.Conn, br *bufio.Reader, host string, port int, reply func(io.Writer) error, fail func(io.Writer), sent []byte, replay bool, body int) {
	target := net.JoinHostPort(host, strconv.Itoa(port))
	tun, trial, fl, err := s.open(host, target)
	if err != nil {
		fail(client)
		return
	}
	defer tun.conn.Close()
	if reply != nil {
		if reply(client) != nil {
			if fl != nil {
				s.leave(host, fl, noVerdict)
			}
			return
		}
	}
	s.carry(client, br, host, target, tun, fl, trial, replay, sent, len(sent) == 0, body, fail)
}

// carry takes an established tunnel from the reply to the client on: the
// client's bytes go to the tunnel and the tunnel's back. A tunnel on trial is
// proved by the tunnel's own first bytes: until they arrive, everything the
// client sent is kept, and a tunnel that dies or stays silent is replaced by
// the VPN target with the same bytes replayed — the client's one request
// lands on the second path. A request that must not be sent twice is not
// replayed: there the failure ends the connection, and only the verdict is
// kept. awaitClient is a CONNECT, whose bytes only come after the reply.
// Nothing serving the destination ends the connection — with fail's answer
// for a plain http request, whose head was sent and has not been answered.
func (s *Server) carry(client net.Conn, br *bufio.Reader, host, target string, tun *tunnel, fl *flight, trial, replay bool, sent []byte, awaitClient bool, body int, fail func(io.Writer)) {
	done := make(chan struct{})
	defer func() {
		close(done)
		tun.conn.Close()
	}()
	from := read(tun.br, done)
	to := read(br, done)
	var pre []byte
	if trial {
		p := s.prove(host, target, tun, from, to, sent, awaitClient, replay, body, done)
		if p.tun == nil {
			if len(sent) > 0 {
				fail(client)
			}
			if fl != nil {
				s.leave(host, fl, p.v)
			} else if p.v == viaVPN {
				s.block(host)
			}
			return
		}
		tun, from, pre = p.tun, p.from, p.pre
		if fl != nil {
			s.leave(host, fl, p.v)
		} else if p.v == viaVPN {
			s.block(host)
		}
		if p.v == viaVPN {
			s.printf("%s: напрямую не отвечает (%s) — через VPN", host, p.why)
		}
	} else if len(sent) > 0 {
		tun.conn.Write(sent)
	}
	if len(pre) > 0 {
		client.Write(pre)
	}
	for from != nil || to != nil {
		select {
		case b, ok := <-to:
			if !ok {
				to = nil
				closeWrite(tun.conn)
				continue
			}
			if _, err := tun.conn.Write(b); err != nil {
				return
			}
		case b, ok := <-from:
			if !ok {
				from = nil
				closeWrite(client)
				continue
			}
			if _, err := client.Write(b); err != nil {
				return
			}
		}
	}
}

// proof is what a trial found: the tunnel to relay through (nil when nothing
// serves the destination, or the request was not replayed), the server bytes
// already read off it, and the verdict.
type proof struct {
	tun  *tunnel
	from <-chan []byte
	pre  []byte
	v    verdict
	why  string
}

// prove runs the trial of a direct tunnel. Until the tunnel speaks, every
// byte of the client is written to it and kept; a tunnel that dies or stays
// silent for firstByte after the client spoke is switched for the VPN
// target, which gets everything back. A client that says nothing for
// client, or sends more than replayCap, proves nothing: its tunnel is
// relayed as it is. So does a request that must not be sent twice when the
// server is silent — a server still reading the body it was sent is no
// failure of the path: only a tunnel that dies is, for such a request. And
// so does a plain http request once the client says more than the body it
// declared: what follows is a request pipelined behind the first, and nobody's
// to ask again. A client that half-closes after its words takes nothing back:
// the trial goes on without it.
func (s *Server) prove(host, target string, tun *tunnel, from, to <-chan []byte, sent []byte, awaitClient, replay bool, body int, done <-chan struct{}) proof {
	replayBuf := append([]byte(nil), sent...)
	tun.conn.Write(sent) // a plain http request is already the client speaking
	wait := s.clock.firstByte
	if awaitClient {
		wait = s.clock.client
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	for {
		select {
		case b, ok := <-from:
			if !ok {
				return s.switchVPN(host, target, tun, replayBuf, replay, done, "соединение оборвано")
			}
			return proof{tun: tun, from: from, pre: b, v: served}
		case <-timer.C:
			if awaitClient || !replay {
				return proof{tun: tun, from: from, v: noVerdict} // nothing to prove: the client said nothing, or the request cannot be asked again
			}
			return s.switchVPN(host, target, tun, replayBuf, replay, done, "нет ответа")
		case b, ok := <-to:
			if !ok {
				to = nil // the client said all it had: nothing of it is lost, the trial goes on
				continue
			}
			tun.conn.Write(b)
			if !awaitClient {
				if !replay {
					continue // the body of a request that is never asked again is kept for nothing
				}
				if body -= len(b); body < 0 {
					return proof{tun: tun, from: from, v: noVerdict} // past the declared body: a request pipelined behind it, committed
				}
			} else {
				awaitClient = false
				timer.Reset(s.clock.firstByte)
			}
			if len(replayBuf)+len(b) > replayCap {
				return proof{tun: tun, from: from, v: noVerdict} // too much to take back: committed
			}
			replayBuf = append(replayBuf, b...)
		}
	}
}

// switchVPN gives up on a direct tunnel: the VPN target is asked for the
// destination and gets everything the client sent. Not replayable, the
// verdict stays and the connection ends.
func (s *Server) switchVPN(host, target string, old *tunnel, replayBuf []byte, replay bool, done <-chan struct{}, why string) proof {
	old.conn.Close()
	if !replay {
		return proof{v: viaVPN, why: why}
	}
	vpn, err := s.connect(s.o.ProbeAddr, target)
	if err != nil {
		return proof{v: noVerdict, why: why} // nothing serves the destination: the next request measures again
	}
	vpn.conn.Write(replayBuf)
	return proof{tun: vpn, from: read(vpn.br, done), v: viaVPN, why: why}
}

// read pumps everything r gives into a channel, which closes when r fails or
// done closes.
func read(r io.Reader, done <-chan struct{}) <-chan []byte {
	ch := make(chan []byte)
	go func() {
		defer close(ch)
		for {
			b := make([]byte, chunk)
			n, err := r.Read(b)
			if n > 0 {
				select {
				case ch <- b[:n]:
				case <-done:
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	return ch
}

// handoff gives the rest of a socks session to xray's socks inbound, which
// speaks the versions and commands the front does not carry itself: SOCKS4,
// BIND, UDP associations. rest is what the client said of it. greeting is
// the greeting of a SOCKS5 session the front has answered already — xray's
// own answer to it, the two bytes that choose the method, is read off and
// dropped, or the client would hear the choice twice.
func (s *Server) handoff(client net.Conn, br *bufio.Reader, greeting, rest []byte) {
	up, err := net.DialTimeout("tcp", s.o.RouterSocksAddr, s.clock.dial)
	if err != nil {
		return
	}
	defer up.Close()
	up.SetDeadline(time.Now().Add(s.clock.dial))
	if greeting != nil {
		if _, err := up.Write(greeting); err != nil {
			return
		}
		var chosen [2]byte
		if _, err := io.ReadFull(up, chosen[:]); err != nil || chosen != [2]byte{5, 0} {
			return
		}
	}
	if _, err := up.Write(rest); err != nil {
		return
	}
	up.SetDeadline(time.Time{})
	go func() {
		io.Copy(up, br)
		closeWrite(up)
	}()
	io.Copy(client, up)
}

func closeWrite(conn net.Conn) {
	if tc, ok := conn.(*net.TCPConn); ok {
		tc.CloseWrite()
	}
}

// hostName is the host as the front keys it: lowercase, no trailing dot.
func hostName(host string) string {
	return strings.ToLower(strings.TrimSuffix(host, "."))
}
