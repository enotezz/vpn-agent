// Package shop finds, for one URL, the servers through which the destination
// answers: it starts a private xray with one http inbound per server and
// requests the URL through every server separately. Anti-VPN shields reject
// exits per address, so the same URL can be refused by one server and served
// by the next one. The private process never touches the live router: it
// listens on its own loopback ports and is gone when Probe returns, or as
// soon as its context is cancelled.
package shop

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"

	"vpn-agent/internal/outbound"
	"vpn-agent/internal/probe"
)

const (
	// basePort is where the private inbounds start. The live machine owns
	// 10800-10802 and 10810-10811; 20700 keeps clear of them and of the
	// ephemeral range.
	defaultBasePort = 20700

	defaultTimeout  = 10 * time.Second
	defaultAttempts = 2
	defaultWorkers  = 10

	// pollPause is how often the ports are polled while xray starts.
	pollPause = 200 * time.Millisecond

	// portDialTimeout bounds the probe of a private port.
	portDialTimeout = 200 * time.Millisecond

	// settle is how long xray that answered on every port gets to die: one
	// inbound it could not bind makes it exit, and the ports must not be
	// believed before that.
	settle = 300 * time.Millisecond

	// termGrace is how long xray gets to exit on SIGTERM before it is killed.
	termGrace = 2 * time.Second

	// stderrTail is how much of xray's stderr a startup failure reports.
	stderrTail = 400
)

var (
	// basePort is a variable so tests can keep clear of a live sweep.
	basePort = defaultBasePort

	// startBudget is how long xray gets to open every inbound.
	startBudget = 10 * time.Second

	// tempRoot is where the private config directory goes; "" is the
	// system temp. Tests point it at their own directory, so they never
	// look at a live sweep's leftovers.
	tempRoot = ""
)

// Options bound one sweep.
type Options struct {
	// Timeout bounds one request through one server.
	Timeout time.Duration

	// Attempts is how many times a server is asked until it answers. Shields
	// drop a fraction of handshakes from datacenter IPs, so one request per
	// server would call working servers dead.
	Attempts int

	// Workers bounds the servers asked at once.
	Workers int

	// Accept approves a status as an answer the destination itself produced.
	Accept func(status int) bool
}

// Result is what one server answered.
type Result struct {
	Tag      string
	OK       bool    // a request was accepted and its body moved
	Status   int     // the last status seen
	MS       float64 // of the accepted request
	Attempts int     // spent before the accepted answer
	Err      error   // the last transport error, when there was one
}

// Probe asks every server and returns one result per server, in server order.
// A dead server is a result, not an error: the sweep only fails when the
// private xray itself cannot run, or when ctx is cancelled — a sweep cut
// short is no verdict about the servers. Cancelling ctx stops the xray and
// removes its config at once.
func Probe(ctx context.Context, xray string, servers []outbound.Server, rawURL string, o Options) ([]Result, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if o.Timeout <= 0 {
		o.Timeout = defaultTimeout
	}
	if o.Attempts <= 0 {
		o.Attempts = defaultAttempts
	}
	if o.Workers <= 0 {
		o.Workers = defaultWorkers
	}
	if o.Accept == nil {
		o.Accept = func(status int) bool { return status < 400 }
	}
	ports := allocPorts(len(servers))
	cfg, err := renderConfig(servers, ports)
	if err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp(tempRoot, "vpn-shop") // 0700: nobody else reads what is written below
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "config.json")
	// The private config carries the server credentials: 0600, like the live one.
	if err := os.WriteFile(path, cfg, 0o600); err != nil {
		os.RemoveAll(dir)
		return nil, err
	}
	stop, err := start(ctx, xray, path, ports)
	if err != nil {
		os.RemoveAll(dir)
		return nil, err
	}
	// A cancelled context (vpn-sense got its SIGTERM) must not wait for the
	// requests in flight: the process and the directory go at once; the
	// deferred cleanup below then finds nothing left to do.
	finished := make(chan struct{})
	defer close(finished)
	go func() {
		select {
		case <-ctx.Done():
			stop()
			os.RemoveAll(dir)
		case <-finished:
		}
	}()
	defer func() {
		stop()
		os.RemoveAll(dir)
	}()

	results := make([]Result, len(servers))
	sem := make(chan struct{}, o.Workers)
	var wg sync.WaitGroup
	for i, s := range servers {
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			results[i] = ask(fmt.Sprintf("127.0.0.1:%d", ports[i]), s.Tag(), rawURL, o)
		})
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err // cut short: the failures below are the cancellation, not the servers
	}
	return results, nil
}

// Pick names the server to pin the host of rawURL to. keep is the tag already
// pinned for the host, "": none. A kept server wins while it still answers —
// re-ranking identical servers would rewrite the config and restart the
// router for nothing. Otherwise the fewest attempts win, then the fastest
// answer. ok is false when no server answered.
func Pick(results []Result, keep string) (tag string, ok bool) {
	var best *Result
	for i := range results {
		r := &results[i]
		if !r.OK {
			continue
		}
		if r.Tag == keep {
			return keep, true
		}
		if best == nil || better(r, best) {
			best = r
		}
	}
	if best == nil {
		return "", false
	}
	return best.Tag, true
}

// better ranks by attempts first, then by the answer time.
func better(a, b *Result) bool {
	if a.Attempts != b.Attempts {
		return a.Attempts < b.Attempts
	}
	return a.MS < b.MS
}

// ask requests rawURL through one private inbound until the answer is
// accepted and its body moves, or the attempts run out. A 200 that stalls is
// the quiet kind of rejection, not a working server; the judgement of a
// transfer is probe's, the same one the direct and router probes use.
func ask(proxyAddr, tag, rawURL string, o Options) Result {
	var r Result
	r.Tag = tag
	for r.Attempts < o.Attempts {
		r.Attempts++
		e := probe.ThroughRouter("http://"+proxyAddr, rawURL, o.Timeout, o.Accept)
		r.Err = e.Err
		if e.Err == nil {
			r.Status = e.Status
		}
		if e.Answered() {
			r.OK, r.MS = true, e.MS
			return r
		}
	}
	return r
}

// allocPorts returns n loopback ports that answer nothing right now.
func allocPorts(n int) []int {
	ports := make([]int, 0, n)
	for port := basePort; len(ports) < n; port++ {
		if !busy(port) {
			ports = append(ports, port)
		}
	}
	return ports
}

// busy reports whether something already listens on the loopback port.
func busy(port int) bool {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), portDialTimeout)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// start runs the private xray and waits until every inbound listens; tests
// replace it with plain loopback listeners.
var start = startXray

// startXray starts xray on the private config and returns a stop that kills
// it; stop is safe to call more than once. An xray that dies before its
// inbounds come up is a startup failure. Cancelling ctx terminates xray.
func startXray(ctx context.Context, xray, configPath string, ports []int) (func(), error) {
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, xray, "run", "-c", configPath)
	cmd.Stdout, cmd.Stderr = &stderr, &stderr
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = termGrace
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	done := make(chan struct{})
	go func() { cmd.Wait(); close(done) }()
	var once sync.Once
	stop := func() { once.Do(func() { cmd.Process.Kill(); <-done }) }
	exited := func() bool {
		select {
		case <-done:
			return true
		default:
			return false
		}
	}
	died := func() error {
		stop()
		return fmt.Errorf("xray exited before its inbounds came up: %s", lastBytes(stderr.String(), stderrTail))
	}

	deadline := time.Now().Add(startBudget)
	up := 0
	for up < len(ports) {
		if exited() {
			return nil, died()
		}
		for _, port := range ports[up:] {
			if busy(port) {
				up++
			} else {
				break
			}
		}
		if time.Now().After(deadline) {
			stop()
			return nil, fmt.Errorf("xray inbounds did not come up: %s", lastBytes(stderr.String(), stderrTail))
		}
		time.Sleep(pollPause)
	}
	// Owner check: a port answers as soon as anything listens on it, and a
	// foreign listener on one of them makes xray exit instead of serving.
	// Give it the moment to do so before the ports are believed.
	time.Sleep(settle)
	if exited() {
		return nil, died()
	}
	return stop, nil
}

// lastBytes returns the last n bytes of s.
func lastBytes(s string, n int) string {
	if len(s) > n {
		return s[len(s)-n:]
	}
	return s
}

type privateInbound struct {
	Tag      string `json:"tag"`
	Listen   string `json:"listen"`
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
}

type privateRule struct {
	Type        string   `json:"type"`
	InboundTag  []string `json:"inboundTag"`
	OutboundTag string   `json:"outboundTag"`
}

type privateConfig struct {
	Log struct {
		LogLevel string `json:"loglevel"`
	} `json:"log"`
	Inbounds  []privateInbound `json:"inbounds"`
	Outbounds []any            `json:"outbounds"`
	Routing   struct {
		DomainStrategy string        `json:"domainStrategy"`
		Rules          []privateRule `json:"rules"`
	} `json:"routing"`
}

// renderConfig renders one http inbound per server and a rule that binds
// each inbound to its server: through inbound i every request rides server i.
func renderConfig(servers []outbound.Server, ports []int) ([]byte, error) {
	var cfg privateConfig
	cfg.Log.LogLevel = "warning"
	for i, s := range servers {
		cfg.Inbounds = append(cfg.Inbounds, privateInbound{
			Tag: "shop-" + s.Tag(), Listen: "127.0.0.1", Port: ports[i], Protocol: "http",
		})
		cfg.Routing.Rules = append(cfg.Routing.Rules, privateRule{
			Type: "field", InboundTag: []string{"shop-" + s.Tag()}, OutboundTag: s.Tag(),
		})
	}
	for _, s := range servers {
		cfg.Outbounds = append(cfg.Outbounds, s)
	}
	cfg.Outbounds = append(cfg.Outbounds, map[string]any{"tag": "direct", "protocol": "freedom"})
	cfg.Routing.DomainStrategy = "AsIs"
	return json.Marshal(cfg)
}
