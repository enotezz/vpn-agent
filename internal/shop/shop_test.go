package shop

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"vpn-agent/internal/outbound"
)

type behavior int

const (
	behaveOK     behavior = iota // always 200
	behaveReject                 // always 403
	behaveFlaky                  // transport error first, 200 then
)

func servers(t *testing.T) []outbound.Server {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(`[{"tag":"sova-a"},{"tag":"sova-b"},{"tag":"sova-c"}]`))
	dec.UseNumber()
	var list []outbound.Server
	if err := dec.Decode(&list); err != nil {
		t.Fatal(err)
	}
	return list
}

// takeStart replaces the private xray with plain loopback listeners: position
// i of ports behaves like behaviors[i]. It also verifies the private config
// the production start would have received.
func takeStart(t *testing.T, svr []outbound.Server, behaviors []behavior) *atomic.Int32 {
	t.Helper()
	old := start
	var listeners []net.Listener
	var attempts []atomic.Int32
	sweeps := &atomic.Int32{}
	start = func(_, configPath string, ports []int) (func(), error) {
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
				sweeps.Add(1)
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
	return sweeps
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

	results, err := Probe("/fake/xray", svr, "http://example.invalid/x", Options{Timeout: 3 * time.Second})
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
}

func TestProbeReportsStartupFailure(t *testing.T) {
	old := start
	start = func(string, string, []int) (func(), error) { return nil, fmt.Errorf("xray не поднялся") }
	t.Cleanup(func() { start = old })

	if _, err := Probe("/fake/xray", servers(t), "http://example.invalid/x", Options{}); err == nil {
		t.Error("упавший xray должен быть ошибкой свипа")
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
}

func TestAllocPortsSkipsBusy(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:20700")
	if err != nil {
		t.Skip("порт 20700 занят системой:", err)
	}
	defer ln.Close()
	ports := allocPorts(2)
	for _, p := range ports {
		if p == 20700 {
			t.Errorf("занятый порт %d попал в выборку: %v", p, ports)
		}
	}
	if len(ports) != 2 {
		t.Fatalf("портов %d, хочется 2", len(ports))
	}
}
