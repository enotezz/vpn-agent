// Package probe measures the VPN servers from this machine.
package probe

import (
	"io"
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

// BodyLimit caps how much body a probe reads. A page that cannot move this
// much within the probe's budget is unusable whatever its status says; a
// smaller page ends with EOF and counts as delivered.
const BodyLimit = 256 * 1024

// E2E is one request with its first 256 KiB of transfer.
type E2E struct {
	OK      bool // accept approved the status
	Skipped bool // there was no target to request: no evidence either way
	Status  int
	MS      float64 // of the whole exchange: headers and the body read
	Err     error

	Bytes int  // body bytes read: stopped at BodyLimit, at an error, or at EOF
	Full  bool // the body ended before BodyLimit: nothing stalled
}

// Throttled reports a stalled transfer: the destination answered, but the
// body stopped moving before the limit or the end. Shields shape the traffic
// of a resource while leaving the status honest — 200 that moves kilobytes
// is the same restriction as a 403, only quieter.
func (e E2E) Throttled() bool { return !e.Full && e.Bytes < BodyLimit }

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
	defer resp.Body.Close()
	// Судим не только код: читаем ограниченный кусок тела и смотрим,
	// доехал ли он до лимита или до конца. Клиентский таймаут режет stalled
	// передачу — Read вернёт ошибку, и это вердикт, а не зависание.
	status := resp.StatusCode
	buf := make([]byte, 32*1024)
	var read int
	var full bool
	for read < BodyLimit {
		n, err := resp.Body.Read(buf)
		read += n
		if err != nil {
			full = err == io.EOF
			break
		}
	}
	return E2E{
		OK:     accept(status),
		Status: status,
		MS:     round(float64(time.Since(start)) / float64(time.Millisecond)),
		Bytes:  read,
		Full:   full,
	}
}

// round keeps one decimal of a millisecond figure.
func round(ms float64) float64 { return math.Round(ms*10) / 10 }
