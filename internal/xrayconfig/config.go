// Package xrayconfig builds the xray config of the split-tunnel router: the
// listed targets go to the VPN servers, everything else goes direct.
package xrayconfig

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strconv"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/outbound"
	"vpn-agent/internal/rtc"
)

const (
	// BalancerTag names the leastPing balancer over every server.
	BalancerTag = "sova-bal"

	// blockTag names the blackhole outbound: where listed traffic goes when
	// the balancer has no live server. Without it xray falls back to its
	// default outbound, the first in the list, which is direct — exactly
	// the path the hosts list exists to avoid.
	blockTag = "block"

	// ObservatoryURL is what the observatory asks every server; the selector's
	// end-to-end probe asks the same URL through the router.
	ObservatoryURL = "https://www.youtube.com/generate_204"

	probeInterval = "5m"

	// probeInboundTag names the internal inbound that sends everything to the
	// VPN target: through it vpn-sense measures the VPN path of a domain
	// before the hosts list knows about it, and the front asks again for a
	// destination the direct path did not serve.
	probeInboundTag = "probe-in"

	// apiTag names the router's commander. It opens a listener of its own on
	// the API port, loopback only: not an inbound, nothing of it is routed,
	// so no rule set can ever cut it off from the caller.
	apiTag = "api"
)

type settings struct {
	Auth string `json:"auth"`
	UDP  bool   `json:"udp"`
}

// Sniffing only picks the route (routeOnly); the destination stays what the
// client asked for. Without routeOnly a socks client connecting by IP gets its
// target rewritten to the sniffed SNI, and every IP/CIDR rule is silently
// bypassed (xray 26.11).
type sniffing struct {
	Enabled      bool     `json:"enabled"`
	DestOverride []string `json:"destOverride"`
	RouteOnly    bool     `json:"routeOnly"`
}

type inbound struct {
	Tag      string    `json:"tag"`
	Listen   string    `json:"listen"`
	Port     int       `json:"port"`
	Protocol string    `json:"protocol"`
	Settings *settings `json:"settings,omitempty"`
	Sniffing sniffing  `json:"sniffing"`
}

// tunInbound is the device pf routes the captured RTC packets into. It
// listens on no port: the packets arrive routed, by the pf rule of the
// capture, and the device keeps its name across restarts because that rule
// names it.
type tunInbound struct {
	Tag      string `json:"tag"`
	Protocol string `json:"protocol"`
	Settings struct {
		Name    string   `json:"name"`
		Gateway []string `json:"gateway"`
	} `json:"settings"`
}

// api is the router's commander. RoutingService alone is enabled: the rules
// of a config are replaced through it without a restart. HandlerService,
// which adds and removes inbounds and outbounds, is not.
type api struct {
	Tag      string   `json:"tag"`
	Listen   string   `json:"listen"`
	Services []string `json:"services"`
}

type directOutbound struct {
	Tag      string   `json:"tag"`
	Protocol string   `json:"protocol"`
	Settings struct{} `json:"settings"`
}

type rule struct {
	Type        string   `json:"type"`
	InboundTag  []string `json:"inboundTag,omitempty"`
	Domain      []string `json:"domain,omitempty"`
	IP          []string `json:"ip,omitempty"`
	Network     string   `json:"network,omitempty"`
	OutboundTag string   `json:"outboundTag,omitempty"`
	BalancerTag string   `json:"balancerTag,omitempty"`
}

type observatory struct {
	SubjectSelector   []string `json:"subjectSelector"`
	ProbeURL          string   `json:"probeUrl"`
	ProbeInterval     string   `json:"probeInterval"`
	EnableConcurrency bool     `json:"enableConcurrency"`
}

type balancer struct {
	Tag         string   `json:"tag"`
	Selector    []string `json:"selector"`
	FallbackTag string   `json:"fallbackTag"`
	Strategy    strategy `json:"strategy"`
}

type strategy struct {
	Type string `json:"type"`
}

type routing struct {
	DomainStrategy string     `json:"domainStrategy"`
	Rules          []rule     `json:"rules"`
	Balancers      []balancer `json:"balancers"`
}

type config struct {
	Log struct {
		LogLevel string `json:"loglevel"`
	} `json:"log"`
	API         *api         `json:"api,omitempty"`
	Inbounds    []any        `json:"inbounds"`
	Outbounds   []any        `json:"outbounds"`
	Routing     routing      `json:"routing"`
	Observatory *observatory `json:"observatory,omitempty"`
}

// TargetTag names where the listed hosts are routed: the pinned server, the
// balancer over every server, or the only server there is.
func TargetTag(servers []outbound.Server, pinned string) string {
	outboundTag, balancerTag := target(servers, pinned)
	if outboundTag != "" {
		return outboundTag
	}
	return balancerTag
}

func target(servers []outbound.Server, pinned string) (outboundTag, balancerTag string) {
	switch {
	case pinned != "":
		return pinned, ""
	case len(servers) > 1:
		return "", BalancerTag
	case len(servers) == 1 && servers[0].Tag() != "":
		return servers[0].Tag(), ""
	default:
		return outbound.ServerTagPrefix, ""
	}
}

// Build renders the xray config. pinned is the outbound tag vpn-select chose;
// with "" and several servers, an observatory probes every server once in
// probeInterval and a leastPing balancer fails over to a live one without a
// restart — and blocks while it has no live server at all, right after a
// start or when a network change killed every probe: direct would be the
// one path the hosts list must never take. pins sends single listed domains
// to their own server: a domain whose exit refuses it (anti-VPN shields do it
// per address) rides a server vpn-sense measured to answer. capture adds the
// tun device pf sends the RTC packets of the rtc list into, with a rule that
// sends everything arriving on it to the same target as the probe: the
// packets carry no hostname, the hosts list has nothing to match.
func Build(servers []outbound.Server, domains, ips []string, pinned string, pins map[string]string, capture bool) ([]byte, error) {
	sniff := sniffing{Enabled: true, DestOverride: []string{"http", "tls", "quic"}, RouteOnly: true}
	// direct stays the first outbound: it is the default for everything the
	// rules do not match.
	cfg := config{Outbounds: []any{directOutbound{Tag: "direct", Protocol: "freedom"}}}
	cfg.Log.LogLevel = "warning"
	// The commander of the hot rules: there whenever the port is known.
	if port, ok := appdir.RouterAPIPort(); ok {
		cfg.API = &api{Tag: apiTag, Listen: "127.0.0.1:" + strconv.Itoa(port), Services: []string{"RoutingService"}}
	}
	cfg.Inbounds = []any{
		// The client inbounds sit behind the front (internal/front), which owns
		// the ports the machine is pointed at and hands them what xray decides.
		inbound{Tag: "http-in", Listen: "127.0.0.1", Port: appdir.RouterHTTPPort(), Protocol: "http", Sniffing: sniff},
		inbound{Tag: "socks-in", Listen: "127.0.0.1", Port: appdir.RouterSocksPort(), Protocol: "socks", Settings: &settings{Auth: "noauth", UDP: true}, Sniffing: sniff},
	}
	// A single server without a tag would leave the rules pointing at a tag
	// no outbound carries: xray accepts such a config and drops every listed
	// connection at runtime. The tag is stamped on a copy.
	if len(servers) == 1 && servers[0].Tag() == "" {
		only := maps.Clone(servers[0])
		only["tag"] = outbound.ServerTagPrefix
		servers = []outbound.Server{only}
	}
	for _, s := range servers {
		cfg.Outbounds = append(cfg.Outbounds, s)
	}
	cfg.Outbounds = append(cfg.Outbounds, map[string]any{"tag": blockTag, "protocol": "blackhole", "settings": struct{}{}})
	cfg.Routing = routing{DomainStrategy: "AsIs", Rules: []rule{}, Balancers: []balancer{}}

	outboundTag, balancerTag := target(servers, pinned)
	if balancerTag != "" {
		cfg.Observatory = &observatory{
			SubjectSelector:   []string{outbound.ServerTagPrefix},
			ProbeURL:          ObservatoryURL,
			ProbeInterval:     probeInterval,
			EnableConcurrency: true,
		}
		cfg.Routing.Balancers = append(cfg.Routing.Balancers, balancer{
			Tag: balancerTag, Selector: []string{outbound.ServerTagPrefix}, FallbackTag: blockTag, Strategy: strategy{Type: "leastPing"},
		})
	}
	// The probe inbound is the first rule: whatever arrives on it rides the
	// VPN target, hosts list or not — that is the whole point of the probe.
	cfg.Inbounds = append(cfg.Inbounds, inbound{
		Tag: probeInboundTag, Listen: "127.0.0.1", Port: appdir.ProbePort(), Protocol: "http", Sniffing: sniff,
	})
	cfg.Routing.Rules = append(cfg.Routing.Rules, rule{
		Type: "field", InboundTag: []string{probeInboundTag}, OutboundTag: outboundTag, BalancerTag: balancerTag,
	})
	if capture {
		var tun tunInbound
		tun.Tag, tun.Protocol = rtc.TunTag, "tun"
		tun.Settings.Name, tun.Settings.Gateway = rtc.TunName, []string{rtc.TunGateway}
		cfg.Inbounds = append(cfg.Inbounds, tun)
		cfg.Routing.Rules = append(cfg.Routing.Rules, rule{
			Type: "field", InboundTag: []string{rtc.TunTag}, OutboundTag: outboundTag, BalancerTag: balancerTag,
		})
	}
	// Pinned domains go before the hosts rule: first match wins, so the pin
	// refines the listed domain instead of losing to it. Only listed domains
	// are pinned — a pin without a hosts entry would silently start routing
	// a domain the list no longer carries.
	listed := make(map[string]bool, len(domains))
	for _, d := range domains {
		listed[d] = true
	}
	for _, d := range slices.Sorted(maps.Keys(pins)) {
		if tag := pins[d]; tag != "" && listed[d] {
			cfg.Routing.Rules = append(cfg.Routing.Rules, rule{Type: "field", Domain: []string{"domain:" + d}, OutboundTag: tag})
		}
	}
	if len(domains) > 0 {
		names := make([]string, len(domains))
		for i, d := range domains {
			names[i] = "domain:" + d
		}
		cfg.Routing.Rules = append(cfg.Routing.Rules, rule{Type: "field", Domain: names, OutboundTag: outboundTag, BalancerTag: balancerTag})
	}
	if len(ips) > 0 {
		cfg.Routing.Rules = append(cfg.Routing.Rules, rule{Type: "field", IP: ips, OutboundTag: outboundTag, BalancerTag: balancerTag})
	}
	cfg.Routing.Rules = append(cfg.Routing.Rules, rule{Type: "field", Network: "tcp,udp", OutboundTag: "direct"})

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(cfg); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// SameButRules reports whether candidate is live with other routing rules
// and nothing else: the same inbounds, outbounds, balancers, observatory
// and API, compared as JSON whatever their order and spacing. Such a
// candidate needs no restart — every outbound its rules name is already
// running — and goes in through the API. Anything else, a config that is
// not JSON included, takes the restart.
func SameButRules(live, candidate []byte) bool {
	var l, c any
	if json.Unmarshal(live, &l) != nil || json.Unmarshal(candidate, &c) != nil {
		return false
	}
	lr, lok := routingOf(l)
	cr, cok := routingOf(c)
	if !lok || !cok {
		return false
	}
	delete(lr, "rules")
	delete(cr, "rules")
	a, lerr := json.Marshal(l)
	b, cerr := json.Marshal(c)
	return lerr == nil && cerr == nil && bytes.Equal(a, b)
}

func routingOf(cfg any) (map[string]any, bool) {
	top, ok := cfg.(map[string]any)
	if !ok {
		return nil, false
	}
	routing, ok := top["routing"].(map[string]any)
	return routing, ok
}

// Routing is the routing of a built config as `xray api adrules` takes it:
// the rules with the balancers they name, the call replacing both whole.
func Routing(cfg []byte) ([]byte, error) {
	var c struct {
		Routing json.RawMessage `json:"routing"`
	}
	if err := json.Unmarshal(cfg, &c); err != nil || len(c.Routing) == 0 || c.Routing[0] != '{' {
		return nil, errors.New("config carries no routing")
	}
	out := append([]byte(`{"routing":`), c.Routing...)
	return append(out, '}'), nil
}

// HasCapture reports whether a built config carries the tun device: the
// router then has what the pf rule sends to, and the capture belongs on.
func HasCapture(cfg []byte) bool {
	var c struct {
		Inbounds []struct {
			Tag string `json:"tag"`
		} `json:"inbounds"`
	}
	if json.Unmarshal(cfg, &c) != nil {
		return false
	}
	for _, i := range c.Inbounds {
		if i.Tag == rtc.TunTag {
			return true
		}
	}
	return false
}
