package xrayconfig

import (
	"bytes"
	"encoding/json"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"vpn-agent/internal/outbound"
)

func servers(t *testing.T, list string) []outbound.Server {
	t.Helper()
	var s []outbound.Server
	dec := json.NewDecoder(strings.NewReader(list))
	dec.UseNumber()
	if err := dec.Decode(&s); err != nil {
		t.Fatal(err)
	}
	return s
}

const twoServers = `[
 {"tag":"sova-de","protocol":"vless","settings":{"vnext":[{"address":"de.example","port":443}]}},
 {"tag":"sova-nl","protocol":"vless","settings":{"vnext":[{"address":"nl.example","port":443}]}}
]`

const sniff = `"sniffing":{"enabled":true,"destOverride":["http","tls","quic"],"routeOnly":true}`

// probeIn is the internal inbound vpn-sense probes through: it rides the VPN
// target no matter what the hosts list says.
const probeIn = `{"tag":"probe-in","listen":"127.0.0.1","port":10802,"protocol":"http",` + sniff + `}`

// tunIn is the device the pf rule of the capture sends RTC packets into: no
// port, a name the rule can rely on, its own address.
const tunIn = `{"tag":"tun-in","protocol":"tun","settings":{"name":"utun941","gateway":["169.254.10.1/30"]}}`

// testObservatory is the observatory URL the tests build with: a placeholder,
// the real one lives in the live observatory-url file.
const testObservatory = "https://observatory.example.com/generate_204"

func build(t *testing.T, servers []outbound.Server, domains, ips []string, pinned string, capture bool, pins ...map[string]string) []byte {
	t.Helper()
	var pinRules map[string]string
	if len(pins) > 0 {
		pinRules = pins[0]
	}
	data, err := Build(servers, domains, ips, pinned, pinRules, capture, testObservatory)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.HasSuffix(data, []byte("\n")) {
		t.Error("Build wrote a trailing newline")
	}
	return data
}

// generic decodes JSON the way any reader would: objects as maps, numbers as
// written. Key order and whitespace no longer matter.
func generic(t *testing.T, data []byte) any {
	t.Helper()
	var v any
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

func assertJSON(t *testing.T, got []byte, want string) {
	t.Helper()
	if !reflect.DeepEqual(generic(t, got), generic(t, []byte(want))) {
		t.Fatalf("config mismatch\n got: %s\nwant: %s", got, want)
	}
}

func TestBuildBalancesEveryServer(t *testing.T) {
	got := build(t, servers(t, twoServers), []string{"typesafe.ai"}, []string{"10.0.0.0/8"}, "", false)
	assertJSON(t, got, `{
	  "log": {"loglevel": "warning"},
	  "api": {"tag":"api","listen":"127.0.0.1:10803","services":["RoutingService"]},
	  "inbounds": [
	    {"tag":"http-in","listen":"127.0.0.1","port":10810,"protocol":"http",`+sniff+`},
	    {"tag":"socks-in","listen":"127.0.0.1","port":10811,"protocol":"socks","settings":{"auth":"noauth","udp":true},`+sniff+`},
	    `+probeIn+`
	  ],
	  "outbounds": [
	    {"tag":"direct","protocol":"freedom","settings":{}},
	    {"tag":"sova-de","protocol":"vless","settings":{"vnext":[{"address":"de.example","port":443}]}},
	    {"tag":"sova-nl","protocol":"vless","settings":{"vnext":[{"address":"nl.example","port":443}]}},
	    {"tag":"block","protocol":"blackhole","settings":{}}
	  ],
	  "routing": {
	    "domainStrategy": "AsIs",
	    "rules": [
	      {"type":"field","inboundTag":["probe-in"],"balancerTag":"sova-bal"},
	      {"type":"field","domain":["domain:typesafe.ai"],"balancerTag":"sova-bal"},
	      {"type":"field","ip":["10.0.0.0/8"],"balancerTag":"sova-bal"},
	      {"type":"field","network":"tcp,udp","outboundTag":"direct"}
	    ],
	    "balancers": [{"tag":"sova-bal","selector":["sova"],"fallbackTag":"block","strategy":{"type":"leastPing"}}]
	  },
	  "observatory": {"subjectSelector":["sova"],"probeUrl":"https://observatory.example.com/generate_204","probeInterval":"5m","enableConcurrency":true}
	}`)
	if TargetTag(servers(t, twoServers), "") != "sova-bal" {
		t.Error("TargetTag without a pin is not the balancer")
	}
}

func TestBuildRoutesToPinnedServer(t *testing.T) {
	s := servers(t, twoServers)
	got := build(t, s, []string{"typesafe.ai"}, nil, "sova-nl", false)
	assertJSON(t, got, `{
	  "log": {"loglevel": "warning"},
	  "api": {"tag":"api","listen":"127.0.0.1:10803","services":["RoutingService"]},
	  "inbounds": [
	    {"tag":"http-in","listen":"127.0.0.1","port":10810,"protocol":"http",`+sniff+`},
	    {"tag":"socks-in","listen":"127.0.0.1","port":10811,"protocol":"socks","settings":{"auth":"noauth","udp":true},`+sniff+`},
	    `+probeIn+`
	  ],
	  "outbounds": [
	    {"tag":"direct","protocol":"freedom","settings":{}},
	    {"tag":"sova-de","protocol":"vless","settings":{"vnext":[{"address":"de.example","port":443}]}},
	    {"tag":"sova-nl","protocol":"vless","settings":{"vnext":[{"address":"nl.example","port":443}]}},
	    {"tag":"block","protocol":"blackhole","settings":{}}
	  ],
	  "routing": {
	    "domainStrategy": "AsIs",
	    "rules": [
	      {"type":"field","inboundTag":["probe-in"],"outboundTag":"sova-nl"},
	      {"type":"field","domain":["domain:typesafe.ai"],"outboundTag":"sova-nl"},
	      {"type":"field","network":"tcp,udp","outboundTag":"direct"}
	    ],
	    "balancers": []
	  }
	}`)
	if TargetTag(s, "sova-nl") != "sova-nl" {
		t.Error("TargetTag with a pin is not the pin")
	}
}

func TestBuildSingleServer(t *testing.T) {
	one := servers(t, `[{"tag":"sova-de"}]`)
	got := build(t, one, nil, []string{"1.2.3.4"}, "", false)
	assertJSON(t, got, `{
	  "log": {"loglevel": "warning"},
	  "api": {"tag":"api","listen":"127.0.0.1:10803","services":["RoutingService"]},
	  "inbounds": [
	    {"tag":"http-in","listen":"127.0.0.1","port":10810,"protocol":"http",`+sniff+`},
	    {"tag":"socks-in","listen":"127.0.0.1","port":10811,"protocol":"socks","settings":{"auth":"noauth","udp":true},`+sniff+`},
	    `+probeIn+`
	  ],
	  "outbounds": [
	    {"tag":"direct","protocol":"freedom","settings":{}},
	    {"tag":"sova-de"},
	    {"tag":"block","protocol":"blackhole","settings":{}}
	  ],
	  "routing": {
	    "domainStrategy": "AsIs",
	    "rules": [
	      {"type":"field","inboundTag":["probe-in"],"outboundTag":"sova-de"},
	      {"type":"field","ip":["1.2.3.4"],"outboundTag":"sova-de"},
	      {"type":"field","network":"tcp,udp","outboundTag":"direct"}
	    ],
	    "balancers": []
	  }
	}`)

	// Без тега правило ссылалось бы на outbound, которого нет: xray такой
	// конфиг принимает и роняет каждое соединение списка. Тег ставится на копии.
	untagged := servers(t, `[{"protocol":"vless"}]`)
	if TargetTag(untagged, "") != "sova" {
		t.Errorf("TargetTag of an untagged single server = %q, want sova", TargetTag(untagged, ""))
	}
	cfg := generic(t, build(t, untagged, nil, nil, "", false)).(map[string]any)
	second := cfg["outbounds"].([]any)[1].(map[string]any)
	if second["tag"] != "sova" {
		t.Errorf("the single server left without a tag: %v", second)
	}
	if first := cfg["routing"].(map[string]any)["rules"].([]any)[0].(map[string]any); first["outboundTag"] != "sova" {
		t.Errorf("rules do not point at the stamped tag: %v", first)
	}
	if untagged[0].Tag() != "" {
		t.Error("Build rewrote the caller's server map")
	}
}

func TestBuildKeepsKeyOrderOfRules(t *testing.T) {
	got := string(build(t, servers(t, twoServers), []string{"a.b"}, nil, "", false))
	order := regexp.MustCompile(`"type": "field",\s*"domain": \[[^\]]*\],\s*"balancerTag": "sova-bal"`)
	if !order.MatchString(got) {
		t.Fatalf("rule keys are out of order:\n%s", got)
	}
}

func TestBuildPinsListedDomainBeforeHostsRule(t *testing.T) {
	// Пин уточняет hosts-правило: первое совпадение побеждает, поэтому
	// закреплённый домен идёт своей строкой перед общим правилом списка.
	got := build(t, servers(t, twoServers), []string{"typesafe.ai", "netflix.com"}, nil, "sova-de", false,
		map[string]string{"netflix.com": "sova-nl"})
	assertJSON(t, got, `{
	  "log": {"loglevel": "warning"},
	  "api": {"tag":"api","listen":"127.0.0.1:10803","services":["RoutingService"]},
	  "inbounds": [
	    {"tag":"http-in","listen":"127.0.0.1","port":10810,"protocol":"http",`+sniff+`},
	    {"tag":"socks-in","listen":"127.0.0.1","port":10811,"protocol":"socks","settings":{"auth":"noauth","udp":true},`+sniff+`},
	    `+probeIn+`
	  ],
	  "outbounds": [
	    {"tag":"direct","protocol":"freedom","settings":{}},
	    {"tag":"sova-de","protocol":"vless","settings":{"vnext":[{"address":"de.example","port":443}]}},
	    {"tag":"sova-nl","protocol":"vless","settings":{"vnext":[{"address":"nl.example","port":443}]}},
	    {"tag":"block","protocol":"blackhole","settings":{}}
	  ],
	  "routing": {
	    "domainStrategy": "AsIs",
	    "rules": [
	      {"type":"field","inboundTag":["probe-in"],"outboundTag":"sova-de"},
	      {"type":"field","domain":["domain:netflix.com"],"outboundTag":"sova-nl"},
	      {"type":"field","domain":["domain:typesafe.ai","domain:netflix.com"],"outboundTag":"sova-de"},
	      {"type":"field","network":"tcp,udp","outboundTag":"direct"}
	    ],
	    "balancers": []
	  }
	}`)
}

func TestBuildAddsTheCaptureDevice(t *testing.T) {
	// Устройство приходит со своим правилом сразу после пробника: всё, что
	// pf направил в него, едет к тому же таргету, что и проба.
	got := build(t, servers(t, twoServers), []string{"typesafe.ai"}, nil, "sova-nl", true)
	assertJSON(t, got, `{
	  "log": {"loglevel": "warning"},
	  "api": {"tag":"api","listen":"127.0.0.1:10803","services":["RoutingService"]},
	  "inbounds": [
	    {"tag":"http-in","listen":"127.0.0.1","port":10810,"protocol":"http",`+sniff+`},
	    {"tag":"socks-in","listen":"127.0.0.1","port":10811,"protocol":"socks","settings":{"auth":"noauth","udp":true},`+sniff+`},
	    `+probeIn+`,
	    `+tunIn+`
	  ],
	  "outbounds": [
	    {"tag":"direct","protocol":"freedom","settings":{}},
	    {"tag":"sova-de","protocol":"vless","settings":{"vnext":[{"address":"de.example","port":443}]}},
	    {"tag":"sova-nl","protocol":"vless","settings":{"vnext":[{"address":"nl.example","port":443}]}},
	    {"tag":"block","protocol":"blackhole","settings":{}}
	  ],
	  "routing": {
	    "domainStrategy": "AsIs",
	    "rules": [
	      {"type":"field","inboundTag":["probe-in"],"outboundTag":"sova-nl"},
	      {"type":"field","inboundTag":["tun-in"],"outboundTag":"sova-nl"},
	      {"type":"field","domain":["domain:typesafe.ai"],"outboundTag":"sova-nl"},
	      {"type":"field","network":"tcp,udp","outboundTag":"direct"}
	    ],
	    "balancers": []
	  }
	}`)
	if !HasCapture(got) {
		t.Error("HasCapture does not see the device")
	}
	// Без пина правило, как и проба, ведёт в балансер.
	got = build(t, servers(t, twoServers), []string{"typesafe.ai"}, nil, "", true)
	rules := generic(t, got).(map[string]any)["routing"].(map[string]any)["rules"].([]any)
	if want := map[string]any{"type": "field", "inboundTag": []any{"tun-in"}, "balancerTag": "sova-bal"}; !reflect.DeepEqual(rules[1], want) {
		t.Errorf("rule 1 = %v, want %v: the capture rule must ride the balancer", rules[1], want)
	}
}

func TestAPIOnlyWhereAPortIsKnown(t *testing.T) {
	// A sandbox that names no API port of its own builds no commander: it
	// must never reach the live router's. One that names it listens there.
	t.Setenv("VPN_SLICE_HOME", t.TempDir())
	if got := build(t, servers(t, twoServers), nil, nil, "sova-nl", false); bytes.Contains(got, []byte(`"api"`)) {
		t.Errorf("a sandbox built a commander without a port:\n%s", got)
	}
	t.Setenv("VPN_SLICE_ROUTER_API_PORT", "20403")
	got := generic(t, build(t, servers(t, twoServers), nil, nil, "sova-nl", false)).(map[string]any)["api"]
	want := map[string]any{"tag": "api", "listen": "127.0.0.1:20403", "services": []any{"RoutingService"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("api = %v, want %v", got, want)
	}
}

func TestSameButRules(t *testing.T) {
	t.Setenv("VPN_SLICE_HOME", "") // the live port: every config here carries the commander
	list := servers(t, twoServers)
	base := build(t, list, []string{"typesafe.ai"}, nil, "sova-nl", false)
	flipped := build(t, list, []string{"typesafe.ai", "youtube.com"}, nil, "sova-nl", false)
	moved := build(t, list, []string{"typesafe.ai"}, nil, "sova-de", false)
	balanced := build(t, list, []string{"typesafe.ai"}, nil, "", false)

	for name, tc := range map[string]struct {
		live, candidate []byte
		want            bool
	}{
		"a flipped domain":       {base, flipped, true},
		"the pin moved":          {base, moved, true},
		"the same config":        {base, base, true},
		"another key order":      {base, reshaped(t, flipped), true},
		"the balancer came":      {base, balanced, false},
		"the balancer went":      {balanced, base, false},
		"live is not JSON":       {[]byte("live"), base, false},
		"candidate is not JSON":  {base, nil, false},
		"candidate has no route": {base, []byte(`{"inbounds":[]}`), false},
	} {
		if got := SameButRules(tc.live, tc.candidate); got != tc.want {
			t.Errorf("%s: SameButRules = %v, want %v", name, got, tc.want)
		}
	}
	// A live config from before the commander existed is not the rules alone.
	t.Setenv("VPN_SLICE_ROUTER_API_PORT", "") // ignored on the live directory
	t.Setenv("VPN_SLICE_HOME", t.TempDir())   // a sandbox with no port: no commander
	older := build(t, list, []string{"typesafe.ai"}, nil, "sova-nl", false)
	if SameButRules(older, base) {
		t.Error("a config without the commander passed as the same but for rules")
	}
}

// reshaped is cfg decoded and encoded again: the same JSON, another spacing
// and another order of keys.
func reshaped(t *testing.T, cfg []byte) []byte {
	t.Helper()
	var v any
	if err := json.Unmarshal(cfg, &v); err != nil {
		t.Fatal(err)
	}
	compact, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := json.Compact(&out, compact); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func TestRouting(t *testing.T) {
	got, err := Routing(build(t, servers(t, twoServers), []string{"typesafe.ai"}, nil, "sova-nl", false))
	if err != nil {
		t.Fatal(err)
	}
	assertJSON(t, got, `{"routing":{
	  "domainStrategy": "AsIs",
	  "rules": [
	    {"type":"field","inboundTag":["probe-in"],"outboundTag":"sova-nl"},
	    {"type":"field","domain":["domain:typesafe.ai"],"outboundTag":"sova-nl"},
	    {"type":"field","network":"tcp,udp","outboundTag":"direct"}
	  ],
	  "balancers": []}}`)

	// The balancers ride with the rules: the call replaces both whole.
	got, err = Routing(build(t, servers(t, twoServers), []string{"typesafe.ai"}, nil, "", false))
	if err != nil || generic(t, got).(map[string]any)["routing"].(map[string]any)["balancers"] == nil {
		t.Errorf("a balanced config's routing lost its balancers: %s, %v", got, err)
	}
	for name, cfg := range map[string][]byte{
		"no routing":   []byte(`{"inbounds":[]}`),
		"null routing": []byte(`{"routing":null}`),
		"not JSON":     []byte("{"),
	} {
		if got, err := Routing(cfg); err == nil {
			t.Errorf("%s: Routing = %s, want an error", name, got)
		}
	}
}

func TestHasCapture(t *testing.T) {
	if HasCapture([]byte("not json")) || HasCapture(nil) {
		t.Error("garbage reads as a config with the device")
	}
	without := build(t, servers(t, twoServers), nil, nil, "", false)
	if HasCapture(without) {
		t.Error("a config without the device reads as carrying it")
	}
}

func TestBuildIgnoresUnlistedAndEmptyPins(t *testing.T) {
	// Пин без записи в hosts молча маршрутизировал бы домен, которого в
	// списке нет; пустой тег — мусор. Ни то, ни другое в конфиг не попадает.
	got := build(t, servers(t, twoServers), []string{"typesafe.ai"}, nil, "", false,
		map[string]string{"ghost.example": "sova-nl", "typesafe.ai": ""})
	assertJSON(t, got, `{
	  "log": {"loglevel": "warning"},
	  "api": {"tag":"api","listen":"127.0.0.1:10803","services":["RoutingService"]},
	  "inbounds": [
	    {"tag":"http-in","listen":"127.0.0.1","port":10810,"protocol":"http",`+sniff+`},
	    {"tag":"socks-in","listen":"127.0.0.1","port":10811,"protocol":"socks","settings":{"auth":"noauth","udp":true},`+sniff+`},
	    `+probeIn+`
	  ],
	  "outbounds": [
	    {"tag":"direct","protocol":"freedom","settings":{}},
	    {"tag":"sova-de","protocol":"vless","settings":{"vnext":[{"address":"de.example","port":443}]}},
	    {"tag":"sova-nl","protocol":"vless","settings":{"vnext":[{"address":"nl.example","port":443}]}},
	    {"tag":"block","protocol":"blackhole","settings":{}}
	  ],
	  "routing": {
	    "domainStrategy": "AsIs",
	    "rules": [
	      {"type":"field","inboundTag":["probe-in"],"balancerTag":"sova-bal"},
	      {"type":"field","domain":["domain:typesafe.ai"],"balancerTag":"sova-bal"},
	      {"type":"field","network":"tcp,udp","outboundTag":"direct"}
	    ],
	    "balancers": [{"tag":"sova-bal","selector":["sova"],"fallbackTag":"block","strategy":{"type":"leastPing"}}]
	  },
	  "observatory": {"subjectSelector":["sova"],"probeUrl":"https://observatory.example.com/generate_204","probeInterval":"5m","enableConcurrency":true}
	}`)
}
