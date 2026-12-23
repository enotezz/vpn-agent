package probe

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"vpn-agent/internal/config"
	"vpn-agent/internal/outbound"
)

func server(t *testing.T, addr string, port int) outbound.Server {
	t.Helper()
	path := filepath.Join(t.TempDir(), "server.json")
	os.WriteFile(path, []byte(fmt.Sprintf(`[{"tag":"a","protocol":"vless","settings":{"vnext":[{"address":%q,"port":%d}]}}]`, addr, port)), 0o600)
	servers, err := outbound.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return servers[0]
}

func TestConnect(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port

	got := Connect(server(t, "127.0.0.1", port), 3, time.Second)
	if got.Samples != 3 || got.Failures != 0 || got.Min <= 0 || got.Min > got.Avg || got.Avg > got.Max {
		t.Errorf("live endpoint: %+v", got)
	}
	if got := Connect(server(t, "127.0.0.1", port), 0, time.Second); got != (TCP{}) {
		t.Errorf("zero samples: %+v, want the zero value", got)
	}
}

func TestConnectFailures(t *testing.T) {
	// A port that listened a moment ago and is closed now is reliably closed.
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	closedPort := ln.Addr().(*net.TCPAddr).Port
	ln.Close()

	// Every failure stays on loopback: no name goes to the system resolver.
	other, _ := net.Listen("tcp", "127.0.0.1:0")
	otherClosed := other.Addr().(*net.TCPAddr).Port
	other.Close()
	for name, s := range map[string]outbound.Server{
		"closed port":         server(t, "127.0.0.1", closedPort),
		"another closed port": server(t, "127.0.0.1", otherClosed),
		"missing port":        server(t, "127.0.0.1", 0),
		"missing address":     outbound.Server(map[string]any{}),
	} {
		got := Connect(s, 2, 200*time.Millisecond)
		if got.Samples != 0 || got.Failures != 2 || got.Alive() || got.Min+got.Avg+got.Max != 0 {
			t.Errorf("%s: %+v, want 2 failures and nothing else", name, got)
		}
	}
}

func TestConnectAll(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	live := server(t, "127.0.0.1", port)
	live["tag"] = "live"
	closed, _ := net.Listen("tcp", "127.0.0.1:0")
	closedPort := closed.Addr().(*net.TCPAddr).Port
	closed.Close()
	dead := server(t, "127.0.0.1", closedPort)
	dead["tag"] = "dead"

	got := ConnectAll([]outbound.Server{live, dead}, 2, 500*time.Millisecond, 8)
	if len(got) != 2 || !got["live"].Alive() || got["dead"].Alive() || got["dead"].Failures != 2 {
		t.Errorf("ConnectAll = %+v", got)
	}
	// workers <= 0 means every server at once, not a producer blocked forever.
	got = ConnectAll([]outbound.Server{live, dead}, 1, 500*time.Millisecond, 0)
	if len(got) != 2 || !got["live"].Alive() || got["dead"].Alive() {
		t.Errorf("ConnectAll without a worker bound = %+v", got)
	}
}

func TestRedirectsAreNotFollowed(t *testing.T) {
	// A provider's block page answering 302 is not the destination's answer
	// on either path: the probe reports the redirect itself and never goes
	// where it points.
	var hits atomic.Int32
	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer elsewhere.Close()
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.URL, http.StatusFound)
	}))
	defer destination.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.URL, http.StatusFound)
	}))
	defer redirect.Close()

	for name, got := range map[string]E2E{
		"direct":        Direct(destination.URL, 2*time.Second, func(int) bool { return true }),
		"through proxy": ThroughRouter(redirect.URL, "http://probe.invalid/", 2*time.Second, func(int) bool { return true }),
	} {
		if got.Err != nil || got.Status != http.StatusFound {
			t.Errorf("%s: %+v, want the 302 reported as it is", name, got)
		}
	}
	if hits.Load() != 0 {
		t.Errorf("a redirect was followed %d times", hits.Load())
	}
}

func TestE2EVerdicts(t *testing.T) {
	// Answered is the one judgement of a transfer, shared by the sweep, the
	// probes and the pins; Restricted is its complement.
	limit := config.Get().Probe.BodyLimit
	cases := []struct {
		name                 string
		e                    E2E
		answered, restricted bool
		reason               string
	}{
		{"empty body delivered", limited(E2E{OK: true, Status: 204, Full: true}), true, false, "status 204"},
		{"body up to the limit", limited(E2E{OK: true, Status: 200, Bytes: limit}), true, false, "status 200"},
		{"stalled body", limited(E2E{OK: true, Status: 200, Bytes: 16 * 1024}), false, true, "передача встала на 16 КБ"},
		{"rejected status", limited(E2E{OK: false, Status: 403, Full: true}), false, true, "status 403"},
		{"rejected status, body cut", limited(E2E{OK: false, Status: 403, Bytes: 300}), false, true, "status 403"},
		{"transport error", limited(E2E{Err: errors.New("connection reset")}), false, true, "connection reset"},
		// net/http wraps the whole URL into the error: a probe URL with a
		// query would reach the log through it.
		{"url error", limited(E2E{Err: &url.Error{Op: "Get", URL: "https://x.example/p?token=S3CRET", Err: errors.New("connection refused")}}), false, true, "connection refused"},
	}
	for _, tc := range cases {
		if tc.e.Answered() != tc.answered || tc.e.Restricted() != tc.restricted || (tc.e.Skipped && tc.e.Restricted()) || (!tc.e.Skipped && tc.e.Answered() == tc.e.Restricted()) {
			t.Errorf("%s: Answered = %v, Restricted = %v; want %v, %v", tc.name, tc.e.Answered(), tc.e.Restricted(), tc.answered, tc.restricted)
		}
		if tc.e.Reason() != tc.reason {
			t.Errorf("%s: Reason = %q, want %q", tc.name, tc.e.Reason(), tc.reason)
		}
	}
	// A skipped probe is no evidence either way.
	skipped := limited(E2E{Skipped: true})
	if skipped.Answered() || skipped.Restricted() || skipped.Reason() != "не проверялась" {
		t.Errorf("skipped: Answered = %v, Restricted = %v, Reason = %q", skipped.Answered(), skipped.Restricted(), skipped.Reason())
	}
}

// limited is an E2E built by hand, as request would have made it: judged
// against the body limit in effect.
func limited(e E2E) E2E {
	e.Limit = config.Get().Probe.BodyLimit
	return e
}

func TestE2EKeepsSmallBody(t *testing.T) {
	// A page that ends within probe.body_head is kept whole in Body, for the
	// caller that reads it; a longer one is counted only, and a stalled one
	// is no page to read.
	head := config.Get().Probe.BodyHead
	cases := []struct {
		name    string
		body    int
		stalled bool
		kept    int
	}{
		{"empty body", 0, false, 0},
		{"a shell", 461, false, 461},
		{"at the head", head, false, head},
		{"past the head", head + 1, false, 0},
		{"stalled", 32 * 1024, true, 0},
	}
	for _, tc := range cases {
		origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Write(make([]byte, tc.body))
			if tc.stalled {
				w.(http.Flusher).Flush()
				<-r.Context().Done()
			}
		}))
		e := Direct(origin.URL, time.Second, func(int) bool { return true })
		origin.Close()
		if e.Bytes != tc.body || e.Full == tc.stalled || len(e.Body) != tc.kept {
			t.Errorf("%s: Bytes = %d, Full = %v, Body = %d bytes; want %d, %v, %d", tc.name, e.Bytes, e.Full, len(e.Body), tc.body, !tc.stalled, tc.kept)
		}
	}
}

func is204(status int) bool { return status == http.StatusNoContent }

func TestThroughRouter(t *testing.T) {
	// The handler runs on its own goroutines, so its knobs are atomic.
	var status, delay atomic.Int64 // status code; delay in nanoseconds
	status.Store(http.StatusNoContent)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Host == "" {
			// A plain-HTTP proxy request carries the absolute target URL.
			http.Error(w, "not a proxy request: "+r.URL.String(), http.StatusBadRequest)
			return
		}
		time.Sleep(time.Duration(delay.Load()))
		w.WriteHeader(int(status.Load()))
	}))
	defer proxy.Close()

	got := ThroughRouter(proxy.URL, "http://probe.invalid/generate_204", 2*time.Second, is204)
	if !got.OK || got.Status != 204 || got.MS < 0 || got.Err != nil {
		t.Errorf("204 through the proxy = %+v", got)
	}

	status.Store(http.StatusBadGateway)
	if got := ThroughRouter(proxy.URL, "http://probe.invalid/generate_204", 2*time.Second, is204); got.OK || got.Status != 502 {
		t.Errorf("502 against a 204 probe = %+v", got)
	}
	// Any answer proves the tunnel when the caller accepts one.
	if got := ThroughRouter(proxy.URL, "http://probe.invalid/", 2*time.Second, func(int) bool { return true }); !got.OK || got.Status != 502 {
		t.Errorf("502 against an any-status probe = %+v", got)
	}

	delay.Store(int64(200 * time.Millisecond))
	if got := ThroughRouter(proxy.URL, "http://probe.invalid/", 20*time.Millisecond, func(int) bool { return true }); got.OK || got.Err == nil {
		t.Errorf("timeout = %+v", got)
	}
	delay.Store(0)

	closed := httptest.NewServer(http.NotFoundHandler())
	addr := closed.URL
	closed.Close()
	if got := ThroughRouter(addr, "http://probe.invalid/", time.Second, func(int) bool { return true }); got.OK || got.Err == nil {
		t.Errorf("dead proxy = %+v", got)
	}

	if got := ThroughRouter("::bad", "http://probe.invalid/", time.Second, func(int) bool { return true }); got.Err == nil {
		t.Errorf("bad proxy address = %+v", got)
	}
	if got := ThroughRouter(proxy.URL, "http://[::1]:namedport/", time.Second, func(int) bool { return true }); got.Err == nil || !strings.Contains(got.Err.Error(), "port") {
		t.Errorf("bad target URL = %+v", got)
	}
}

func TestTransferMeasurement(t *testing.T) {
	// Маленькая страница: тело дочитано до EOF — не throttled.
	small := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, strings.Repeat("x", 1024))
	}))
	defer small.Close()
	got := Direct(small.URL, 2*time.Second, func(int) bool { return true })
	if got.Bytes != 1024 || !got.Full || got.Throttled() {
		t.Errorf("маленькая страница = %+v", got)
	}

	// Больше лимита: лимит дочитан в срок — не throttled.
	big := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, strings.Repeat("x", config.Get().Probe.BodyLimit+1024))
	}))
	defer big.Close()
	got = Direct(big.URL, 5*time.Second, func(int) bool { return true })
	if got.Bytes != config.Get().Probe.BodyLimit || got.Full || got.Throttled() {
		t.Errorf("страница больше лимита = %+v", got)
	}

	// linear.app класс: заголовки честные, тело встаёт после 16 КБ —
	// бюджет сгорает, и это вердикт, а не зависание.
	block := make(chan struct{})
	stalled := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(make([]byte, 16*1024))
		w.(http.Flusher).Flush()
		<-block
	}))
	t.Cleanup(func() { close(block); stalled.Close() })
	got = Direct(stalled.URL, 300*time.Millisecond, func(int) bool { return true })
	if !got.Throttled() || got.Bytes != 16*1024 {
		t.Errorf("душёная передача = %+v", got)
	}
}

func TestDirect(t *testing.T) {
	// The handler runs on its own goroutines, so its knobs are atomic.
	var status, delay atomic.Int64 // status code; delay in nanoseconds
	status.Store(http.StatusNoContent)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(time.Duration(delay.Load()))
		w.WriteHeader(int(status.Load()))
	}))
	defer origin.Close()

	got := Direct(origin.URL, 2*time.Second, is204)
	if !got.OK || got.Status != 204 || got.MS < 0 || got.Err != nil {
		t.Errorf("204 direct = %+v", got)
	}

	status.Store(http.StatusForbidden)
	if got := Direct(origin.URL, 2*time.Second, is204); got.OK || got.Status != 403 || got.Err != nil {
		t.Errorf("403 against a 204 probe = %+v", got)
	}

	delay.Store(int64(200 * time.Millisecond))
	if got := Direct(origin.URL, 20*time.Millisecond, func(int) bool { return true }); got.OK || got.Err == nil {
		t.Errorf("timeout = %+v", got)
	}
	delay.Store(0)

	closed := httptest.NewServer(http.NotFoundHandler())
	addr := closed.URL
	closed.Close()
	if got := Direct(addr, time.Second, func(int) bool { return true }); got.OK || got.Err == nil {
		t.Errorf("dead origin = %+v", got)
	}
	if got := Direct("http://[::1]:namedport/", time.Second, func(int) bool { return true }); got.Err == nil || !strings.Contains(got.Err.Error(), "port") {
		t.Errorf("bad target URL = %+v", got)
	}
}
