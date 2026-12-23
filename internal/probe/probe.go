// Package probe measures the paths from this machine: TCP handshakes to the
// VPN servers, and end-to-end requests through the router's proxy or direct,
// judged by status and by whether the body moved.
package probe

import (
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	"vpn-agent/internal/config"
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

// ConnectAll probes every server in parallel, at most workers at a time;
// workers <= 0 means every server at once. Results are keyed by outbound tag.
func ConnectAll(servers []outbound.Server, samples int, timeout time.Duration, workers int) map[string]TCP {
	if workers <= 0 {
		workers = len(servers)
	}
	results := make(map[string]TCP, len(servers))
	var (
		mu  sync.Mutex
		wg  sync.WaitGroup
		sem = make(chan struct{}, workers)
	)
	for _, s := range servers {
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			t := Connect(s, samples, timeout)
			mu.Lock()
			results[s.Tag()] = t
			mu.Unlock()
		})
	}
	wg.Wait()
	return results
}

// E2E is one request with its first Limit bytes of transfer.
type E2E struct {
	OK      bool // accept approved the status
	Skipped bool // there was no target to request: no evidence either way
	Status  int
	MS      float64 // of the whole exchange: headers and the body read
	Err     error

	Limit int    // the body limit the request ran with: probe.body_limit; 0 when unknown
	Bytes int    // body bytes read: stopped at Limit, at an error, or at EOF
	Full  bool   // the body ended before Limit: nothing stalled
	Body  []byte // the body whole, kept only when it ended within probe.body_head; nil otherwise
}

// Throttled reports a stalled transfer: the destination answered, but the
// body stopped moving before the limit or the end. Shields shape the traffic
// of a resource while leaving the status honest — 200 that moves kilobytes
// is the same restriction as a 403, only quieter. Without a known limit the
// body is not judged.
func (e E2E) Throttled() bool { return !e.Full && e.Limit > 0 && e.Bytes < e.Limit }

// Answered reports evidence from a path: the destination answered with an
// accepted status AND moved its body, to the limit or to its end. A 200
// whose body stalled is the quiet kind of restriction, not evidence; so is
// a redirect away from the target or a dropped connection.
func (e E2E) Answered() bool { return e.OK && !e.Throttled() }

// Restricted reports a restricted path: no answer, a rejected one, or an
// honest status with a stalled body. A skipped probe is no evidence either
// way and never counts.
func (e E2E) Restricted() bool { return !e.Skipped && !e.Answered() }

// Reason names why the path did not answer: the status that was not
// accepted, the transport error, or the point where the body stalled. The
// error comes without the URL net/http wraps it with: a probe URL may carry
// a query the log must not repeat.
func (e E2E) Reason() string {
	switch {
	case e.Skipped:
		return "не проверялась"
	case !e.OK && e.Err == nil:
		return fmt.Sprintf("status %d", e.Status)
	case e.Err != nil:
		var uerr *url.Error
		if errors.As(e.Err, &uerr) {
			return uerr.Err.Error()
		}
		return e.Err.Error()
	case e.Throttled():
		return fmt.Sprintf("передача встала на %d КБ", e.Bytes/1024)
	default:
		return fmt.Sprintf("status %d", e.Status)
	}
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
	defer resp.Body.Close()
	// Судим не только код: читаем ограниченный кусок тела и смотрим,
	// доехал ли он до лимита или до конца. Клиентский таймаут режет stalled
	// передачу — Read вернёт ошибку, и это вердикт, а не зависание.
	//
	// probe.body_limit is the cap: a page that cannot move this much within
	// the probe's budget is unusable whatever its status says; a smaller page
	// ends with EOF and counts as delivered. probe.read_chunk is how much is
	// asked for at a time. probe.body_head bounds the body an E2E keeps in
	// Body: a page that ends within it is kept whole for a caller that reads
	// it; a longer one is counted only.
	status := resp.StatusCode
	p := config.Get().Probe
	buf := make([]byte, p.ReadChunk)
	var read int
	var full bool
	var body []byte
	for read < p.BodyLimit {
		n, err := resp.Body.Read(buf)
		read += n
		if len(body) < p.BodyHead {
			body = append(body, buf[:n]...)
		}
		if err != nil {
			full = err == io.EOF
			break
		}
	}
	if !full || read > p.BodyHead {
		body = nil
	}
	return E2E{
		OK:     accept(status),
		Status: status,
		MS:     round(float64(time.Since(start)) / float64(time.Millisecond)),
		Limit:  p.BodyLimit,
		Bytes:  read,
		Full:   full,
		Body:   body,
	}
}

// round keeps one decimal of a millisecond figure.
func round(ms float64) float64 { return math.Round(ms*10) / 10 }
