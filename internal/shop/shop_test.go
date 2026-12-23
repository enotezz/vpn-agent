package shop

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"vpn-agent/internal/config"
	"vpn-agent/internal/outbound"
	"vpn-agent/internal/probe"
)

type behavior int

const (
	behaveOK     behavior = iota // always 200
	behaveReject                 // always 403
	behaveFlaky                  // transport error first, 200 then
	behaveStall                  // 200 whose body stops after a flush and never ends
)

func servers(t *testing.T) []outbound.Server {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(`[{"tag":"sova-a","protocol":"vless"},{"tag":"sova-b","protocol":"vless"},{"tag":"sova-c","protocol":"vless"}]`))
	dec.UseNumber()
	var list []outbound.Server
	if err := dec.Decode(&list); err != nil {
		t.Fatal(err)
	}
	return list
}

// freePort returns a loopback port that is closed right now.
func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port
}

// useSandbox moves the private inbounds off shop.base_port (a live sweep
// holds that port, and a test must neither collide with it nor skip because
// of it) and the private config directory into the test's own temp dir, so
// nothing looks at what a live sweep leaves in the system temp.
func useSandbox(t *testing.T) {
	t.Helper()
	setBasePort(t, freePort(t))
	savedRoot := tempRoot
	tempRoot = t.TempDir()
	t.Cleanup(func() { tempRoot = savedRoot })
}

// setBasePort moves the private inbounds to port for the test.
func setBasePort(t *testing.T, port int) {
	t.Helper()
	t.Cleanup(config.Override(fmt.Sprintf("shop.base_port = %d", port)))
}

// takeStart replaces the private xray with plain loopback listeners: position
// i of ports behaves like behaviors[i]. It also verifies the private config
// the production start would have received.
func takeStart(t *testing.T, svr []outbound.Server, behaviors []behavior) {
	t.Helper()
	useSandbox(t)
	old := start
	var listeners []net.Listener
	var attempts []atomic.Int32
	start = func(_ context.Context, _ string, configPath string, ports []int) (func(), error) {
		if len(ports) != len(behaviors) {
			return nil, fmt.Errorf("инбаундов %d, хочется %d", len(ports), len(behaviors))
		}
		info, err := os.Stat(configPath)
		if err != nil {
			return nil, err
		}
		if info.Mode().Perm() != 0o600 {
			return nil, fmt.Errorf("права приватного конфига %v, хочется 0600", info.Mode().Perm())
		}
		data, err := os.ReadFile(configPath)
		if err != nil {
			return nil, err
		}
		var cfg struct {
			Inbounds []struct {
				Tag  string `json:"tag"`
				Port int    `json:"port"`
			} `json:"inbounds"`
			Routing struct {
				Rules []struct {
					InboundTag  []string `json:"inboundTag"`
					OutboundTag string   `json:"outboundTag"`
				} `json:"rules"`
			} `json:"routing"`
		}
		if err := json.Unmarshal(data, &cfg); err != nil {
			return nil, err
		}
		byTag := map[string]int{}
		for i, in := range cfg.Inbounds {
			byTag[in.Tag] = i
		}
		for _, r := range cfg.Routing.Rules {
			if len(r.InboundTag) != 1 {
				continue
			}
			if idx, ok := byTag[r.InboundTag[0]]; ok && r.OutboundTag != svr[idx].Tag() {
				return nil, fmt.Errorf("инбаунд %s ведёт к %s, хочется %s", r.InboundTag[0], r.OutboundTag, svr[idx].Tag())
			}
		}
		attempts = make([]atomic.Int32, len(ports))
		for i, port := range ports {
			ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
			if err != nil {
				return nil, err
			}
			listeners = append(listeners, ln)
			srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Host == "" {
					http.Error(w, "не прокси-запрос: "+r.URL.String(), http.StatusBadRequest)
					return
				}
				switch behaviors[i] {
				case behaveOK:
					w.WriteHeader(http.StatusOK)
				case behaveReject:
					http.Error(w, "nope", http.StatusForbidden)
				case behaveFlaky:
					if attempts[i].Add(1) == 1 {
						panic(http.ErrAbortHandler)
					}
					w.WriteHeader(http.StatusOK)
				case behaveStall:
					w.WriteHeader(http.StatusOK)
					w.(http.Flusher).Flush()
					<-r.Context().Done() // the body never ends
				}
			})}
			go srv.Serve(ln)
		}
		return func() {
			for _, ln := range listeners {
				ln.Close()
			}
		}, nil
	}
	t.Cleanup(func() {
		start = old
		for _, ln := range listeners {
			ln.Close()
		}
	})
}

func find(results []Result, tag string) Result {
	for _, r := range results {
		if r.Tag == tag {
			return r
		}
	}
	return Result{}
}

func TestProbeAsksEveryServerSeparately(t *testing.T) {
	svr := servers(t)
	takeStart(t, svr, []behavior{behaveOK, behaveReject, behaveFlaky})

	results, err := Probe(context.Background(), "/fake/xray", svr, "http://example.invalid/x", Options{Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 3 {
		t.Fatalf("результатов %d, хочется 3", len(results))
	}
	a := find(results, "sova-a")
	if !a.OK || a.Status != 200 || a.Attempts != 1 {
		t.Errorf("sova-a: %+v", a)
	}
	b := find(results, "sova-b")
	if b.OK || b.Status != 403 || b.Attempts != 2 {
		t.Errorf("sova-b: %+v", b)
	}
	c := find(results, "sova-c")
	if !c.OK || c.Attempts != 2 {
		t.Errorf("sova-c: %+v", c)
	}
	assertSandboxEmpty(t)
}

func TestProbeRefusesAStallingBody(t *testing.T) {
	// A 200 whose body stops moving is the quiet kind of rejection: the
	// server is not a working exit for the URL, whatever its status says.
	svr := servers(t)[:2]
	takeStart(t, svr, []behavior{behaveOK, behaveStall})

	results, err := Probe(context.Background(), "/fake/xray", svr, "http://example.invalid/big", Options{Timeout: 300 * time.Millisecond, Attempts: 2})
	if err != nil {
		t.Fatal(err)
	}
	if tag, ok := Pick(results, ""); !ok || tag != "sova-a" {
		t.Errorf("Pick = %q, %v; хочется sova-a: стена тела не считается ответом", tag, ok)
	}
	if b := find(results, "sova-b"); b.OK || b.Attempts != 2 {
		t.Errorf("sova-b: %+v, хочется два отказа", b)
	}
}

func TestProbeTakesABigBodyAsAnAnswer(t *testing.T) {
	// 300 KiB is past the read limit: the transfer moved, that is an answer.
	// The old copy of the reading loop called it "not moved" and left the
	// sweep blind for every heavy page.
	svr := servers(t)
	useSandbox(t)
	old := start
	start = func(_ context.Context, _ string, _ string, ports []int) (func(), error) {
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", ports[0]))
		if err != nil {
			return nil, err
		}
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Write(make([]byte, 300*1024))
		})}
		go srv.Serve(ln)
		return func() { ln.Close() }, nil
	}
	t.Cleanup(func() { start = old })

	results, err := Probe(context.Background(), "/fake/xray", svr[:1], "http://example.invalid/heavy", Options{Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || !results[0].OK || results[0].Attempts != 1 {
		t.Errorf("results = %+v, хочется один ответ с первой попытки", results)
	}
}

func TestProbeReportsStartupFailure(t *testing.T) {
	useSandbox(t)
	old := start
	start = func(context.Context, string, string, []int) (func(), error) {
		return nil, fmt.Errorf("xray не поднялся")
	}
	t.Cleanup(func() { start = old })

	if _, err := Probe(context.Background(), "/fake/xray", servers(t), "http://example.invalid/x", Options{}); err == nil {
		t.Error("упавший xray должен быть ошибкой свипа")
	}
}

// TestHelperProcess is the fake xray startXray is tested against; it runs
// only when started as a helper, see helperXray.
func TestHelperProcess(t *testing.T) {
	if os.Getenv("VPN_SHOP_HELPER") != "1" {
		return
	}
	args := os.Args[3:] // program name, -test.run=TestHelperProcess, --
	if args[0] == "exit" {
		os.Exit(3)
	}
	if args[0] == "listen" || args[0] == "die-late" {
		for _, p := range args[1:] {
			var port int
			fmt.Sscan(p, &port)
			if _, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port)); err != nil {
				os.Exit(4)
			}
		}
		if args[0] == "die-late" {
			time.Sleep(100 * time.Millisecond)
			os.Exit(3)
		}
	}
	for {
		time.Sleep(time.Hour) // until killed; a bare select{} reads as a deadlock to the runtime
	}
}

// helperXray writes a script that runs the test binary as the fake xray.
func helperXray(t *testing.T, mode string, ports ...int) string {
	t.Helper()
	dir := t.TempDir()
	var ps []string
	for _, p := range ports {
		ps = append(ps, fmt.Sprint(p))
	}
	script := "#!/bin/sh\nVPN_SHOP_HELPER=1 exec \"" + os.Args[0] + "\" -test.run=^TestHelperProcess$ -- " + mode + " " + strings.Join(ps, " ") + "\n"
	path := filepath.Join(dir, "xray")
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func configFor(t *testing.T, ports []int) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	cfg, err := renderConfig(servers(t)[:len(ports)], ports)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestStartXrayOutcomes(t *testing.T) {
	t.Cleanup(config.Override("shop.start_budget = \"700ms\""))

	ports := func(n int) []int {
		out := make([]int, n)
		for i := range out {
			out[i] = freePort(t)
		}
		return out
	}
	t.Run("comes up", func(t *testing.T) {
		t.Cleanup(config.Override("shop.start_budget = \"3s\"")) // as below: under the load of the whole suite a start takes longer
		p := ports(2)
		stop, err := startXray(context.Background(), helperXray(t, "listen", p...), configFor(t, p), p)
		if err != nil {
			t.Fatal(err)
		}
		for _, port := range p {
			if !busy(port) {
				t.Errorf("порт %d не слушает после старта", port)
			}
		}
		stop()
		stop() // safe twice
		time.Sleep(50 * time.Millisecond)
		if busy(p[0]) || busy(p[1]) {
			t.Error("stop оставил инбаунды открытыми")
		}
	})
	t.Run("exits before the inbounds", func(t *testing.T) {
		// The helper is this binary again, race-instrumented: under the load
		// of the whole suite in parallel it can take longer to start and exit
		// than the budget of a calm machine, and then reads as "did not come
		// up". The exit is what is waited for here, so the budget is generous.
		t.Cleanup(config.Override("shop.start_budget = \"3s\""))
		p := ports(1)
		if _, err := startXray(context.Background(), helperXray(t, "exit", p...), configFor(t, p), p); err == nil || !strings.Contains(err.Error(), "exited before its inbounds came up") {
			t.Errorf("err = %v, хочется «exited before its inbounds came up»", err)
		}
	})
	t.Run("never opens them", func(t *testing.T) {
		p := ports(1)
		_, err := startXray(context.Background(), helperXray(t, "hang", p...), configFor(t, p), p)
		if err == nil || !strings.Contains(err.Error(), "did not come up") {
			t.Errorf("err = %v, хочется «did not come up» по истечении бюджета", err)
		}
		if busy(p[0]) {
			t.Error("процесс пережил отказ")
		}
	})
	t.Run("binds, then dies", func(t *testing.T) {
		// Owner check: the ports answered, but not for long — a listener
		// that is already gone must not pass for a serving inbound.
		p := ports(1)
		_, err := startXray(context.Background(), helperXray(t, "die-late", p...), configFor(t, p), p)
		if err == nil || !strings.Contains(err.Error(), "exited before its inbounds came up") {
			t.Errorf("err = %v, хочется «exited before its inbounds came up»", err)
		}
	})
	t.Run("cancelled context kills it", func(t *testing.T) {
		p := ports(1)
		ctx, cancel := context.WithCancel(context.Background())
		stop, err := startXray(ctx, helperXray(t, "listen", p...), configFor(t, p), p)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		defer stop()
		cancel()
		deadline := time.Now().Add(5 * time.Second)
		for busy(p[0]) && time.Now().Before(deadline) {
			time.Sleep(50 * time.Millisecond)
		}
		if busy(p[0]) {
			t.Error("xray пережил отмену контекста")
		}
	})
}

func TestProbeCancellationRemovesTheConfig(t *testing.T) {
	// SIGTERM to vpn-sense cancels the context: the sweep stops at once and
	// takes its credentials file with it, without waiting for the requests.
	svr := servers(t)
	useSandbox(t)
	old := start
	var mu sync.Mutex
	var conns []net.Conn
	arrived := make(chan struct{}, 1)
	start = func(_ context.Context, _, _ string, ports []int) (func(), error) {
		// A proxy on the allocated port that holds every connection and
		// answers nothing: the request hangs until the connections go.
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", ports[0]))
		if err != nil {
			return nil, err
		}
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				mu.Lock()
				conns = append(conns, conn)
				mu.Unlock()
				select {
				case arrived <- struct{}{}:
				default:
				}
			}
		}()
		return func() {
			ln.Close()
			mu.Lock()
			for _, c := range conns {
				c.Close()
			}
			mu.Unlock()
		}, nil
	}
	t.Cleanup(func() { start = old })

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		<-arrived // the request is in flight and hanging: now the signal comes
		cancel()
	}()
	started := time.Now()
	_, err := Probe(ctx, "/fake/xray", svr[:1], "http://example.invalid/x", Options{Timeout: 5 * time.Second, Attempts: 1})
	// A sweep cut short is an error, not "nobody answered": the caller must
	// not record an empty sweep against the domain.
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if time.Since(started) > 4*time.Second {
		t.Errorf("перебор ждал запросов вместо отмены: %v", time.Since(started))
	}
	assertSandboxEmpty(t)
}

func TestProbeRefusesACancelledContext(t *testing.T) {
	useSandbox(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Probe(ctx, "/fake/xray", servers(t), "http://example.invalid/x", Options{}); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want context.Canceled before anything starts", err)
	}
	assertSandboxEmpty(t)
}

// assertSandboxEmpty checks that the sweep left nothing behind in its temp
// root: no config with credentials, no directory.
func assertSandboxEmpty(t *testing.T) {
	t.Helper()
	if left, err := os.ReadDir(tempRoot); err != nil || len(left) != 0 {
		t.Errorf("приватный конфиг или каталог пережил перебор: %v, %v", left, err)
	}
}

func TestPickPrefersFewestAttemptsThenSpeed(t *testing.T) {
	results := []Result{
		{Tag: "a", OK: true, Status: 200, Attempts: 2, MS: 100},
		{Tag: "b", OK: true, Status: 200, Attempts: 1, MS: 900},
		{Tag: "c", OK: false, Status: 403, Attempts: 2},
	}
	tag, ok := Pick(results, "")
	if !ok || tag != "b" {
		t.Errorf("Pick = %q, %v; хочется b", tag, ok)
	}
	// Уже закреплённый сервер остаётся, пока отвечает: переранжирование
	// одинаковых серверов лишь перезапускало бы роутер.
	if tag, _ := Pick(results, "a"); tag != "a" {
		t.Errorf("Pick с текущим = %q; хочется a", tag)
	}
	if tag, ok := Pick([]Result{{Tag: "c", OK: false, Status: 403, Attempts: 2}}, ""); ok || tag != "" {
		t.Errorf("Pick без ответивших = %q, %v", tag, ok)
	}
	// The tie-break on time, never exercised by a stub: same attempts, the
	// faster answer wins.
	if tag, _ := Pick([]Result{
		{Tag: "slow", OK: true, Attempts: 1, MS: 900}, {Tag: "fast", OK: true, Attempts: 1, MS: 100},
	}, ""); tag != "fast" {
		t.Errorf("Pick при равных попытках = %q; хочется fast", tag)
	}
}

func TestAllocPortsSkipsBusy(t *testing.T) {
	base := freePort(t)
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", base))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	useSandbox(t)
	setBasePort(t, base)
	ports := allocPorts(2)
	if len(ports) != 2 || ports[0] == base || ports[1] == base || ports[0] == ports[1] {
		t.Errorf("портов %v: занятый %d не должен попасть в выборку", ports, base)
	}
}

func TestAskUsesTheProbeVerdict(t *testing.T) {
	// The sweep judges a transfer exactly like the probes do: the status is
	// accepted only when the body moved.
	var hits atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) == 1 {
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			<-r.Context().Done()
			return
		}
		fmt.Fprint(w, "ok")
	}))
	defer origin.Close()
	o := Options{Timeout: 300 * time.Millisecond, Attempts: 3, Accept: func(int) bool { return true }}
	r := ask(strings.TrimPrefix(origin.URL, "http://"), "sova-a", "http://example.invalid/", o)
	if !r.OK || r.Attempts != 2 || r.MS <= 0 {
		t.Errorf("ask = %+v, хочется ответ со второй попытки", r)
	}
	if e := probe.Direct(origin.URL, time.Second, func(int) bool { return true }); !e.Answered() {
		t.Errorf("проба прямого пути не увидела тело: %+v", e)
	}
}
