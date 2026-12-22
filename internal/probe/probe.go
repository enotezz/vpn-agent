// Package probe measures the VPN servers from this machine.
package probe

import (
	"math"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	"vpn-agent/internal/outbound"
)

// TCP is the outcome of repeated TCP handshakes to a server endpoint.
type TCP struct {
	Samples  int     // successful handshakes
	Failures int     // failed handshakes
	Min      float64 // milliseconds over the successful handshakes
	Avg      float64
	Max      float64
}

// Alive reports whether at least one handshake got through.
func (t TCP) Alive() bool { return t.Samples > 0 }

// Connect dials the server's endpoint samples times in a row.
func Connect(s outbound.Server, samples int, timeout time.Duration) TCP {
	var t TCP
	var target string
	if addr, port := s.Endpoint(); addr != "" && port != "" {
		target = net.JoinHostPort(addr, port)
	}
	var sum float64
	for range samples {
		start := time.Now()
		conn, err := net.DialTimeout("tcp", target, timeout)
		if err != nil {
			t.Failures++
			continue
		}
		conn.Close()
		ms := round(float64(time.Since(start)) / float64(time.Millisecond))
		if t.Samples == 0 || ms < t.Min {
			t.Min = ms
		}
		if ms > t.Max {
			t.Max = ms
		}
		sum += ms
		t.Samples++
	}
	if t.Samples > 0 {
		t.Avg = round(sum / float64(t.Samples))
	}
	return t
}

// ConnectAll probes every server in parallel, at most workers at a time.
// Results are keyed by outbound tag.
func ConnectAll(servers []outbound.Server, samples int, timeout time.Duration, workers int) map[string]TCP {
	results := make(map[string]TCP, len(servers))
	var (
		mu  sync.Mutex
		wg  sync.WaitGroup
		sem = make(chan struct{}, workers)
	)
	for _, s := range servers {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			t := Connect(s, samples, timeout)
			mu.Lock()
			results[s.Tag()] = t
			mu.Unlock()
		}()
	}
	wg.Wait()
	return results
}

// E2E is one request through the router's http proxy.
type E2E struct {
	OK      bool // accept approved the status
	Skipped bool // there was no target to request: no evidence either way
	Status  int
	MS      float64
	Err     error
}

// ThroughRouter requests rawURL through the router's http proxy: an end-to-end
// check of the path the listed hosts take. OK when accept approves the status.
func ThroughRouter(proxyAddr, rawURL string, timeout time.Duration, accept func(status int) bool) E2E {
	proxy, err := url.Parse(proxyAddr)
	if err != nil {
		return E2E{Err: err}
	}
	return request(&http.Transport{Proxy: http.ProxyURL(proxy)}, rawURL, timeout, accept)
}

// Direct requests rawURL without any proxy: the plain path a destination takes
// when it is not in the hosts list.
func Direct(rawURL string, timeout time.Duration, accept func(status int) bool) E2E {
	return request(&http.Transport{}, rawURL, timeout, accept)
}

// request judges the first response: a redirect away from the target is not
// the answer the caller would see either.
func request(transport *http.Transport, rawURL string, timeout time.Duration, accept func(status int) bool) E2E {
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	start := time.Now()
	resp, err := client.Get(rawURL)
	if err != nil {
		return E2E{Err: err}
	}
	resp.Body.Close()
	return E2E{
		OK:     accept(resp.StatusCode),
		Status: resp.StatusCode,
		MS:     round(float64(time.Since(start)) / float64(time.Millisecond)),
	}
}

// round keeps one decimal of a millisecond figure.
func round(ms float64) float64 { return math.Round(ms*10) / 10 }
