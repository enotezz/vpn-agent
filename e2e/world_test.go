package e2e

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"vpn-agent/internal/outbound"
)

// origin answers every request with its name. It is what a destination
// looks like from an exit: the test tells the origins apart by the name in
// the body, so it sees which exit — which server — carried a domain.
type origin struct {
	name string
	srv  *httptest.Server
	mu   sync.Mutex
	hits []string // "host path" of every request
	// refuse is a path prefix answered with refused instead of 200: the
	// target's exit does not serve the domain from here.
	refuse  string
	refused int
}

func newOrigin(t *testing.T, name string) *origin {
	t.Helper()
	o := &origin{name: name}
	o.srv = httptest.NewServer(http.HandlerFunc(o.serve))
	t.Cleanup(o.srv.Close)
	return o
}

func (o *origin) serve(w http.ResponseWriter, r *http.Request) {
	o.mu.Lock()
	o.hits = append(o.hits, r.Host+" "+r.URL.Path)
	status := http.StatusOK
	if o.refuse != "" && strings.HasPrefix(r.URL.Path, o.refuse) {
		status = o.refused
	}
	o.mu.Unlock()
	w.Header().Set("X-Origin", o.name)
	w.WriteHeader(status)
	fmt.Fprintln(w, "ORIGIN-"+o.name)
}

// refusePath makes every request under prefix answer with status.
func (o *origin) refusePath(prefix string, status int) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.refuse, o.refused = prefix, status
}

// seen is how many requests for host the origin answered.
func (o *origin) seen(host string) int {
	o.mu.Lock()
	defer o.mu.Unlock()
	n := 0
	for _, hit := range o.hits {
		if h, _, ok := strings.Cut(hit, " "); ok && h == host {
			n++
		}
	}
	return n
}

// exit is the far side of a stand-in server: the http proxy its xray hands
// every connection to. It connects the origin whatever the target was — a
// domain of the test resolves nowhere — and remembers what was asked.
type exit struct {
	name string
	ln   net.Listener
	mu   sync.Mutex
	asks []string // every CONNECT target: "host:port"
}

func newExit(t *testing.T, name string, to *origin) *exit {
	t.Helper()
	e := &exit{name: name}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	e.ln = ln
	go e.serve(to)
	t.Cleanup(func() { ln.Close() })
	return e
}

func (e *exit) serve(to *origin) {
	for {
		conn, err := e.ln.Accept()
		if err != nil {
			return
		}
		go e.tunnel(conn, to)
	}
}

// tunnel is one CONNECT: the request is read off the client, the origin
// answers in its place.
func (e *exit) tunnel(client net.Conn, to *origin) {
	defer client.Close()
	br := bufio.NewReader(client)
	req, err := http.ReadRequest(br)
	if err != nil || req.Method != http.MethodConnect {
		return
	}
	e.mu.Lock()
	e.asks = append(e.asks, req.Host)
	e.mu.Unlock()
	up, err := net.Dial("tcp", to.srv.Listener.Addr().String())
	if err != nil {
		return
	}
	defer up.Close()
	time.AfterFunc(30*time.Second, func() { client.Close(); up.Close() })
	if _, err := client.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n")); err != nil {
		return
	}
	done := make(chan struct{}, 2)
	go func() {
		io.Copy(up, br)
		closeWrite(up)
		done <- struct{}{}
	}()
	go func() {
		io.Copy(client, up)
		closeWrite(client)
		done <- struct{}{}
	}()
	<-done
	<-done
}

func closeWrite(conn net.Conn) {
	if tc, ok := conn.(*net.TCPConn); ok {
		tc.CloseWrite()
	}
}

func (e *exit) snapshot() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string(nil), e.asks...)
}

// asked is how many connections the exit was asked for the host:port.
func (e *exit) asked(target string) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	n := 0
	for _, ask := range e.asks {
		if ask == target {
			n++
		}
	}
	return n
}

// server is one stand-in for a VPN server of the subscription: its entry in
// server.json, and the process that answers the router at that endpoint.
// The process is an xray that takes vless and hands the connection to the
// exit, so the router's own outbound settings are exercised as they are.
type server struct {
	name    string // names its files
	remarks string // the subscription remarks; the flag in them names the tag
	uuid    string
	address string
	port    string
	tag     string // set by writeList, the way sub-update numbers it
	exit    *exit
	hold    bool // there and dead: accepts the connection and never answers
	ln      net.Listener
}

// outbound is the server as the subscription carries it.
func (s *server) outbound() outbound.Server {
	port, _ := strconv.Atoi(s.port)
	return outbound.Server{
		"protocol": "vless",
		"settings": map[string]any{"vnext": []any{map[string]any{
			"address": s.address, "port": port,
			"users": []any{map[string]any{"id": s.uuid, "encryption": "none"}},
		}}},
		"streamSettings": map[string]any{"network": "tcp", "security": "none"},
	}
}

// body is a subscription listing these servers.
func body(servers ...*server) []byte {
	type entry struct {
		Remarks   string            `json:"remarks"`
		Outbounds []outbound.Server `json:"outbounds"`
	}
	var list []entry
	for _, s := range servers {
		list = append(list, entry{s.remarks, []outbound.Server{s.outbound()}})
	}
	data, err := json.Marshal(list)
	if err != nil {
		panic(err)
	}
	return data
}

const (
	flagAD = "🇦🇩 Andorra" // tags sova-ad
	flagBE = "🇧🇪 Belgium" // tags sova-be
)

// startServer runs a stand-in at a free loopback port and waits until it
// answers there. Its exit leads to its own origin, named like it.
func (s *sandbox) startServer(remarks string, e *exit) *server {
	s.t.Helper()
	srv := s.newServer(remarks, e, strconv.Itoa(freePort(s.t)))
	inboundPort, _ := strconv.Atoi(srv.port)
	cfg := map[string]any{
		"log":       map[string]any{"loglevel": "warning"},
		"inbounds":  []any{map[string]any{"listen": "127.0.0.1", "port": inboundPort, "protocol": "vless", "settings": map[string]any{"clients": []any{map[string]any{"id": srv.uuid}}, "decryption": "none"}}},
		"outbounds": []any{map[string]any{"protocol": "http", "settings": map[string]any{"servers": []any{map[string]any{"address": "127.0.0.1", "port": e.ln.Addr().(*net.TCPAddr).Port}}}}},
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		s.t.Fatal(err)
	}
	path := filepath.Join(s.root, srv.name+".json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		s.t.Fatal(err)
	}
	s.supervise(srv.name, filepath.Join(s.root, srv.name+".log"), xray, "run", "-c", path)
	port, _ := strconv.Atoi(srv.port)
	if !listenWithin(port, 10*time.Second) {
		s.t.Fatalf("%s did not come up:\n%s", srv.name, readBytes(s.t, filepath.Join(s.root, srv.name+".log")))
	}
	return srv
}

// startHole runs a server that is there and dead: it accepts the vless
// connection and never answers, the way a hung server does.
func (s *sandbox) startHole(remarks string) *server {
	s.t.Helper()
	srv := s.newServer(remarks, nil, strconv.Itoa(freePort(s.t)))
	ln, err := net.Listen("tcp", "127.0.0.1:"+srv.port)
	if err != nil {
		s.t.Fatal(err)
	}
	srv.hold, srv.ln = true, ln
	go func() {
		var held []net.Conn
		for {
			conn, err := ln.Accept()
			if err != nil {
				for _, c := range held {
					c.Close()
				}
				return
			}
			held = append(held, conn)
		}
	}()
	s.t.Cleanup(func() { ln.Close() })
	return srv
}

func (s *sandbox) newServer(remarks string, e *exit, port string) *server {
	srv := &server{name: "standin" + strconv.Itoa(len(s.supervised)+1), remarks: remarks, uuid: newUUID(s.t), address: "127.0.0.1", port: port, exit: e}
	s.secret = append(s.secret, srv.uuid)
	return srv
}

// panel is a subscription panel of the test: it serves what it is told and
// remembers what asked.
type panel struct {
	srv    *httptest.Server
	path   string // where it serves the subscription: the token is in it
	mu     sync.Mutex
	body   []byte
	status int // 0 is 200
	calls  []panelCall
}

type panelCall struct {
	path, agent, hwid string
}

func newPanel(t *testing.T, list []byte) *panel {
	t.Helper()
	p := &panel{body: list}
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		p.calls = append(p.calls, panelCall{r.URL.Path, r.Header.Get("User-Agent"), r.Header.Get("X-HWID")})
		status := p.status
		if status == 0 {
			status = http.StatusOK
		}
		p.mu.Unlock()
		w.WriteHeader(status)
		w.Write(p.body)
	}))
	t.Cleanup(p.srv.Close)
	return p
}

// serve makes the panel answer the next requests with status and body.
func (p *panel) serve(status int, body []byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.status, p.body = status, body
}

func (p *panel) requests() []panelCall {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]panelCall(nil), p.calls...)
}

// fakeJev stands in for TypeSafe AI: it answers a choice question the way
// the real one does, with a tag of the offered ones, or fails as told.
type fakeJev struct {
	srv   *httptest.Server
	mu    sync.Mutex
	pick  string // the tag it chooses; "" is the first offered
	fail  string // "", "500" or "garbage"
	calls []jevCall
}

type jevCall struct {
	path, auth string
	body       []byte
}

func newFakeJev(t *testing.T) *fakeJev {
	j := &fakeJev{}
	j.srv = httptest.NewServer(http.HandlerFunc(j.serve))
	t.Cleanup(j.srv.Close)
	return j
}

func (j *fakeJev) serve(w http.ResponseWriter, r *http.Request) {
	data, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	j.mu.Lock()
	j.calls = append(j.calls, jevCall{r.URL.Path, r.Header.Get("Authorization"), data})
	pick, fail := j.pick, j.fail
	j.mu.Unlock()
	switch fail {
	case "500":
		http.Error(w, "boom", http.StatusInternalServerError)
		return
	case "garbage":
		io.WriteString(w, "<html>not an answer</html>")
		return
	}
	var req struct {
		Questions map[string]struct {
			Criteria map[string]json.RawMessage `json:"criteria"`
		} `json:"questions"`
	}
	if err := json.Unmarshal(data, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var options []string
	for tag := range req.Questions["question"].Criteria {
		options = append(options, tag)
	}
	sort.Strings(options)
	choice := ""
	for _, tag := range options {
		if choice == "" || tag == pick {
			choice = tag
		}
	}
	fmt.Fprintf(w, `{"answers":{"question":{"type":"choice","choice":%q,"confidence":0.9,"probabilities":{%q:0.9}}}}`, choice, choice)
}

// choose makes Jev pick tag from what it is offered.
func (j *fakeJev) choose(tag string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.pick, j.fail = tag, ""
}

// failWith makes Jev answer with a server error or with garbage.
func (j *fakeJev) failWith(mode string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.fail = mode
}

func (j *fakeJev) requests() []jevCall {
	j.mu.Lock()
	defer j.mu.Unlock()
	return append([]jevCall(nil), j.calls...)
}
