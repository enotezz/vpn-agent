// Package shop finds, for one URL, the servers through which the destination
// answers: it starts a private xray with one http inbound per server and
// requests the URL through every server separately. Anti-VPN shields reject
// exits per address, so the same URL can be refused by one server and served
// by the next one. The private process never touches the live router: it
// listens on its own loopback ports and is gone when Probe returns.
package shop

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"vpn-agent/internal/outbound"
)

// basePort is where the private inbounds start. The live router owns
// 10800-10802; 20700 keeps clear of it and of the ephemeral range.
const basePort = 20700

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
	OK       bool    // a request was accepted
	Status   int     // the accepted status, or the last one seen
	MS       float64 // of the accepted request
	Attempts int     // spent before the accepted answer
	Err      error   // the last error when nothing was accepted
}

// Probe asks every server and returns one result per server, in server order.
// A dead server is a result, not an error: the sweep only fails when the
// private xray itself cannot run.
func Probe(xray string, servers []outbound.Server, rawURL string, o Options) ([]Result, error) {
	if o.Timeout <= 0 {
		o.Timeout = 10 * time.Second
	}
	if o.Attempts <= 0 {
		o.Attempts = 2
	}
	if o.Workers <= 0 {
		o.Workers = 10
	}
	if o.Accept == nil {
		o.Accept = func(status int) bool { return status < 400 }
	}
	ports := allocPorts(len(servers))
	cfg, err := renderConfig(servers, ports)
	if err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp("", "vpn-shop")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "config.json")
	// The private config carries the server credentials: 0600, like the live one.
	if err := os.WriteFile(path, cfg, 0o600); err != nil {
		return nil, err
	}
	stop, err := start(xray, path, ports)
	if err != nil {
		return nil, err
	}
	defer stop()

	results := make([]Result, len(servers))
	sem := make(chan struct{}, o.Workers)
	var wg sync.WaitGroup
	for i, s := range servers {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, s outbound.Server) {
			defer wg.Done()
			defer func() { <-sem }()
			results[i] = ask(fmt.Sprintf("127.0.0.1:%d", ports[i]), s.Tag(), rawURL, o)
		}(i, s)
	}
	wg.Wait()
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
// accepted or the attempts run out. An accepted answer must also move its
// body: a 200 that stalls is the quiet kind of rejection, not a working
// server.
func ask(proxy, tag, rawURL string, o Options) Result {
	var r Result
	r.Tag = tag
	for r.Attempts < o.Attempts {
		r.Attempts++
		status, ms, moved, err := request(proxy, rawURL, o.Timeout)
		switch {
		case err != nil:
			r.Err = err
		default:
			r.Err = nil
			r.Status = status
			if o.Accept(status) && moved {
				r.OK, r.MS = true, ms
				return r
			}
		}
	}
	return r
}

// request judges the first response, redirects not followed: a redirect away
// from the target is not the answer the caller would see either. moved
// reports a body that reached the limit or the end within the budget.
func request(proxyAddr, rawURL string, timeout time.Duration) (status int, ms float64, moved bool, err error) {
	proxyURL, err := url.Parse("http://" + proxyAddr)
	if err != nil {
		return 0, 0, false, err
	}
	tr := &http.Transport{Proxy: http.ProxyURL(proxyURL)}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	start := time.Now()
	resp, err := client.Get(rawURL)
	if err != nil {
		return 0, 0, false, err
	}
	defer resp.Body.Close()
	status = resp.StatusCode
	// Читаем ограниченный кусок тела: клиентский таймаут режет stalled
	// передачу, и это вердикт, а не зависание.
	const bodyLimit = 256 * 1024
	buf := make([]byte, 32*1024)
	read := 0
	for read < bodyLimit {
		n, rerr := resp.Body.Read(buf)
		read += n
		if rerr != nil {
			moved = rerr == io.EOF
			break
		}
	}
	return status, float64(time.Since(start)) / float64(time.Millisecond), moved, nil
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
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 200*time.Millisecond)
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
// it. An xray that dies before its inbounds come up is a startup failure.
func startXray(xray, configPath string, ports []int) (func(), error) {
	var stderr bytes.Buffer
	cmd := exec.Command(xray, "run", "-c", configPath)
	cmd.Stdout, cmd.Stderr = &stderr, &stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	done := make(chan struct{})
	go func() { cmd.Wait(); close(done) }()
	stop := func() {
		cmd.Process.Kill()
		<-done
	}
	deadline := time.Now().Add(10 * time.Second)
	up := 0
	for up < len(ports) {
		select {
		case <-done:
			stop()
			tail := stderr.String()
			if len(tail) > 400 {
				tail = tail[len(tail)-400:]
			}
			return nil, fmt.Errorf("xray exited before its inbounds came up: %s", tail)
		default:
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
			return nil, fmt.Errorf("xray inbounds did not come up: %s", stderr.String())
		}
		time.Sleep(200 * time.Millisecond)
	}
	return stop, nil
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
