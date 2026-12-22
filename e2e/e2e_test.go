// Package e2e runs the five commands as real processes against a real xray.
//
// The tests run in a container and nowhere else — e2e/run.sh cross-compiles
// the commands and this test binary and runs them in an Alpine container
// without a network — because they start xray processes and listen on a
// router's ports: there they cannot reach the user's router, live directory
// or agents. TestMain refuses the host; on it, and without VPN_AGENT_E2E=1
// (the runner sets it), every test skips, so the package still compiles with
// the rest of the module.
//
// Each test gets a sandbox: its own live directory under VPN_SLICE_HOME, its
// own HOME and TMPDIR, its own PATH — a stub launchctl and nothing else —
// and the five ports of its own, the front's and xray's behind it. Inside it
// the commands do for real what they do on the user's machine: build a
// config, let xray validate it, replace the live files, and restart the
// router through launchctl. The
// "VPN servers" are stand-ins — an xray that takes vless and hands the
// connection to an exit of the test — so the test sees which server carried
// a domain.
package e2e

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The binaries under test and the xray they run; TestMain fills them in.
var (
	binDir string
	xray   string
)

func TestMain(m *testing.M) {
	if os.Getenv("VPN_AGENT_E2E") != "1" {
		os.Exit(m.Run()) // every test skips: binDir stays empty
	}
	if !inContainer() {
		fatal(errors.New("these tests start xray processes and listen on a router's ports: run them in a container, e2e/run.sh"))
	}
	// The commands were built by the runner for this container.
	if binDir = os.Getenv("VPN_AGENT_E2E_BIN"); binDir == "" {
		fatal(errors.New("VPN_AGENT_E2E_BIN does not name the commands: e2e/run.sh sets it"))
	}
	if xray = findXray(); xray == "" {
		fatal(errors.New("xray not found: set VPN_AGENT_E2E_XRAY or put xray in PATH"))
	}
	os.Exit(m.Run())
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "e2e:", err)
	os.Exit(1)
}

// inContainer reports whether this is a container: Docker's and podman's
// markers. The tests run only there.
func inContainer() bool {
	return exists("/.dockerenv") || exists("/run/.containerenv")
}

// findXray names the xray binary: the one the run asked for, else the first
// one on PATH.
func findXray() string {
	if p := os.Getenv("VPN_AGENT_E2E_XRAY"); p != "" {
		return p
	}
	for _, candidate := range []string{"xray", "/usr/local/bin/xray"} {
		if p, err := exec.LookPath(candidate); err == nil {
			return p
		}
	}
	return ""
}

// The ports of the sandboxes come from a band of the tests' own, 22000
// upward: below the ephemeral range, where a port the kernel hands out is
// anyone's for an outgoing connection to take between here and the bind —
// the front makes several loopback connections per request — and outside the
// ranges the machine's agents take (10800-10802, 10810-10811) and the ones
// the server sweep takes anywhere (20700-21700). The band is walked, never
// scanned afresh, so two ports of one sandbox are never the same.
var nextPort = bandStart

const (
	bandStart = 22000
	bandEnd   = 23000
)

// freePort is a loopback port nothing listens on right now.
func freePort(t *testing.T) int {
	t.Helper()
	for port := nextPort; port < bandEnd; port++ {
		ln, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(port))
		if err != nil {
			continue
		}
		ln.Close()
		nextPort = port + 1
		if nextPort == bandEnd {
			nextPort = bandStart
		}
		return port
	}
	t.Fatal("no free port in the band of the tests")
	return 0
}

// newUUID is a vless user id for a stand-in: random, and a valid UUID.
func newUUID(t *testing.T) string {
	t.Helper()
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// get requests url through the http proxy on port, the way a client of the
// router does, and returns what the destination answered: its status, body
// and X-Origin. An https URL goes through as CONNECT, the shape the router's
// journal carries.
func get(port int, rawURL string) (status int, body, origin string, err error) {
	proxy := &url.URL{Scheme: "http", Host: net.JoinHostPort("127.0.0.1", strconv.Itoa(port))}
	client := &http.Client{
		Timeout:   8 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyURL(proxy)},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Get(rawURL)
	if err != nil {
		return 0, "", "", err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return resp.StatusCode, "", "", err
	}
	return resp.StatusCode, string(data), resp.Header.Get("X-Origin"), nil
}

// getSocks requests http://host/ through the socks5 inbound on port and
// returns the body; a socks client is three handshakes, not worth a library.
func getSocks(port int, host string) (body string, err error) {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 8*time.Second)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(8 * time.Second))
	if _, err = conn.Write([]byte{5, 1, 0}); err != nil {
		return "", err
	}
	if _, err = io.ReadFull(conn, make([]byte, 2)); err != nil {
		return "", err
	}
	if len(host) > 255 {
		return "", errors.New("host too long for socks5")
	}
	request := append([]byte{5, 1, 0, 3, byte(len(host))}, host...)
	if _, err = conn.Write(append(request, 0, 80)); err != nil {
		return "", err
	}
	var reply [4]byte
	if _, err = io.ReadFull(conn, reply[:]); err != nil {
		return "", err
	}
	var skip int
	switch reply[3] {
	case 1:
		skip = 4
	case 4:
		skip = 16
	case 3:
		var n [1]byte
		if _, err = io.ReadFull(conn, n[:]); err != nil {
			return "", err
		}
		skip = int(n[0])
	}
	if _, err = io.ReadFull(conn, make([]byte, skip+2)); err != nil {
		return "", err
	}
	if _, err = fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host); err != nil {
		return "", err
	}
	data, err := io.ReadAll(conn)
	if err != nil {
		return "", err
	}
	if _, rest, ok := strings.Cut(string(data), "\r\n\r\n"); ok {
		return rest, nil
	}
	return "", errors.New("no answer through socks")
}

// listenWithin polls the loopback port until something accepts there.
func listenWithin(port int, within time.Duration) bool {
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	for deadline := time.Now().Add(within); time.Now().Before(deadline); {
		conn, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err == nil {
			conn.Close()
			return true
		}
		time.Sleep(50 * time.Millisecond)
	}
	return false
}

// xconfig is the live config as the tests read it: inbounds, rules and the
// outbounds they name.
type xconfig struct {
	Inbounds []struct {
		Tag  string `json:"tag"`
		Port int    `json:"port"`
	} `json:"inbounds"`
	Outbounds []struct {
		Tag      string `json:"tag"`
		Protocol string `json:"protocol"`
	} `json:"outbounds"`
	Routing struct {
		Rules []struct {
			Type        string   `json:"type"`
			InboundTag  []string `json:"inboundTag"`
			Domain      []string `json:"domain"`
			IP          []string `json:"ip"`
			OutboundTag string   `json:"outboundTag"`
			BalancerTag string   `json:"balancerTag"`
		} `json:"rules"`
		Balancers []struct {
			Tag string `json:"tag"`
		} `json:"balancers"`
	} `json:"routing"`
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func readBytes(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return data
}

func writeFile(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func mustJSON(t *testing.T, path string, v any) {
	t.Helper()
	if err := json.Unmarshal(readBytes(t, path), v); err != nil {
		t.Fatalf("%s: %v", filepath.Base(path), err)
	}
}

// want fails when got does not carry every text, printing got whole: these
// are outputs people read in logs.
func want(t *testing.T, what, got string, texts ...string) {
	t.Helper()
	for _, text := range texts {
		if !strings.Contains(got, text) {
			t.Errorf("%s does not carry %q:\n%s", what, text, got)
		}
	}
}

func wantNot(t *testing.T, what, got string, texts ...string) {
	t.Helper()
	for _, text := range texts {
		if strings.Contains(got, text) {
			t.Errorf("%s carries %q:\n%s", what, text, got)
		}
	}
}

// within runs f and returns how long it took.
func within(f func()) time.Duration {
	start := time.Now()
	f()
	return time.Since(start)
}
