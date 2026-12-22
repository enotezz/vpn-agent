package xrayconfig

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"vpn-agent/internal/outbound"
	"vpn-agent/internal/warp"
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

// build builds the config; a device turns the WARP tunnel on.
func build(t *testing.T, servers []outbound.Server, domains, ips []string, pinned string, pins map[string]string, device ...*warp.Profile) []byte {
	t.Helper()
	var w *warp.Profile
	if len(device) > 0 {
		w = device[0]
	}
	data, err := Build(servers, domains, ips, pinned, pins, w)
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
	got := build(t, servers(t, twoServers), []string{"typesafe.ai"}, []string{"10.0.0.0/8"}, "", nil)
	assertJSON(t, got, `{
	  "log": {"loglevel": "warning"},
	  "inbounds": [
	    {"tag":"http-in","listen":"127.0.0.1","port":10800,"protocol":"http",`+sniff+`},
	    {"tag":"socks-in","listen":"127.0.0.1","port":10801,"protocol":"socks","settings":{"auth":"noauth","udp":true},`+sniff+`},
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
	  "observatory": {"subjectSelector":["sova"],"probeUrl":"https://www.youtube.com/generate_204","probeInterval":"5m","enableConcurrency":true}
	}`)
	if TargetTag(servers(t, twoServers), "") != "sova-bal" {
		t.Error("TargetTag without a pin is not the balancer")
	}
}

func TestBuildRoutesToPinnedServer(t *testing.T) {
	s := servers(t, twoServers)
	got := build(t, s, []string{"typesafe.ai"}, nil, "sova-nl", nil)
	assertJSON(t, got, `{
	  "log": {"loglevel": "warning"},
	  "inbounds": [
	    {"tag":"http-in","listen":"127.0.0.1","port":10800,"protocol":"http",`+sniff+`},
	    {"tag":"socks-in","listen":"127.0.0.1","port":10801,"protocol":"socks","settings":{"auth":"noauth","udp":true},`+sniff+`},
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
	got := build(t, one, nil, []string{"1.2.3.4"}, "", nil)
	assertJSON(t, got, `{
	  "log": {"loglevel": "warning"},
	  "inbounds": [
	    {"tag":"http-in","listen":"127.0.0.1","port":10800,"protocol":"http",`+sniff+`},
	    {"tag":"socks-in","listen":"127.0.0.1","port":10801,"protocol":"socks","settings":{"auth":"noauth","udp":true},`+sniff+`},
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
	cfg := generic(t, build(t, untagged, nil, nil, "", nil)).(map[string]any)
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
	got := string(build(t, servers(t, twoServers), []string{"a.b"}, nil, "", nil))
	order := regexp.MustCompile(`"type": "field",\s*"domain": \[[^\]]*\],\s*"balancerTag": "sova-bal"`)
	if !order.MatchString(got) {
		t.Fatalf("rule keys are out of order:\n%s", got)
	}
}

func TestBuildPinsListedDomainBeforeHostsRule(t *testing.T) {
	// Пин уточняет hosts-правило: первое совпадение побеждает, поэтому
	// закреплённый домен идёт своей строкой перед общим правилом списка.
	got := build(t, servers(t, twoServers), []string{"typesafe.ai", "netflix.com"}, nil, "sova-de",
		map[string]string{"netflix.com": "sova-nl"})
	assertJSON(t, got, `{
	  "log": {"loglevel": "warning"},
	  "inbounds": [
	    {"tag":"http-in","listen":"127.0.0.1","port":10800,"protocol":"http",`+sniff+`},
	    {"tag":"socks-in","listen":"127.0.0.1","port":10801,"protocol":"socks","settings":{"auth":"noauth","udp":true},`+sniff+`},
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

// warpProfile is a syntactic WARP device: the keys are nobody's.
func warpProfile() *warp.Profile {
	return &warp.Profile{
		PrivateKey: "yL0kApRiZW4VFfNkKAQ/nYxnMFT3AH0dfVkj1GAlr1k=",
		Address:    []string{"172.16.0.2/32", "2606:4700:110:81f3:2a5b:3cad:9d4e:9ea6/128"},
		PeerKey:    "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
		Endpoint:   "engage.cloudflareclient.com:2408",
		Reserved:   []int{35, 74, 190},
		Since:      "2026-12-22T13:50:00Z",
	}
}

// warpOut is warpProfile() rendered, chained over sova-nl; probeWarpIn is the
// inbound everything through which rides the tunnel.
const warpOut = `{"tag":"warp","protocol":"wireguard","settings":{"secretKey":"yL0kApRiZW4VFfNkKAQ/nYxnMFT3AH0dfVkj1GAlr1k=","address":["172.16.0.2/32","2606:4700:110:81f3:2a5b:3cad:9d4e:9ea6/128"],"peers":[{"publicKey":"bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=","endpoint":"engage.cloudflareclient.com:2408","allowedIPs":["0.0.0.0/0","::/0"],"keepAlive":25}],"reserved":[35,74,190],"mtu":1280},"streamSettings":{"sockopt":{"dialerProxy":"sova-nl"}}}`

const probeWarpIn = `{"tag":"probe-warp-in","listen":"127.0.0.1","port":10803,"protocol":"http",` + sniff + `}`

func TestBuildChainsWarpOverThePin(t *testing.T) {
	// Туннель WARP едет через закреплённый сервер: его endpoint набирается
	// через этот outbound. Вместе с туннелем приходят его пробный вход и
	// правила доменов, закреплённых за ним, — перед общим hosts-правилом,
	// как всякое закрепление.
	got := build(t, servers(t, twoServers), []string{"typesafe.ai", "medium.example.com"}, nil, "sova-nl",
		map[string]string{"medium.example.com": "warp", "typesafe.ai": "sova-de"}, warpProfile())
	cfg := generic(t, got).(map[string]any)
	if out := cfg["outbounds"].([]any); len(out) != 5 || !reflect.DeepEqual(out[4], generic(t, []byte(warpOut))) {
		t.Errorf("outbounds = %v\nwant the warp outbound after the blackhole:\n%s", out, warpOut)
	}
	in := cfg["inbounds"].([]any)
	if len(in) != 4 || !reflect.DeepEqual(in[3], generic(t, []byte(probeWarpIn))) {
		t.Errorf("inbounds = %v\nwant the warp probe inbound last:\n%s", in, probeWarpIn)
	}
	rules := cfg["routing"].(map[string]any)["rules"].([]any)
	want := []string{
		`{"type":"field","inboundTag":["probe-in"],"outboundTag":"sova-nl"}`,
		`{"type":"field","inboundTag":["probe-warp-in"],"outboundTag":"warp"}`,
		`{"type":"field","domain":["domain:medium.example.com"],"outboundTag":"warp"}`,
		`{"type":"field","domain":["domain:typesafe.ai"],"outboundTag":"sova-de"}`,
		`{"type":"field","domain":["domain:typesafe.ai","domain:medium.example.com"],"outboundTag":"sova-nl"}`,
		`{"type":"field","network":"tcp,udp","outboundTag":"direct"}`,
	}
	if len(rules) != len(want) {
		t.Fatalf("rules = %v", rules)
	}
	for i, w := range want {
		if !reflect.DeepEqual(rules[i], generic(t, []byte(w))) {
			t.Errorf("rule %d = %v, want %s", i, rules[i], w)
		}
	}
}

func TestBuildWarpNeedsAServerToRide(t *testing.T) {
	// На балансере туннелю не на чем ехать: ни outbound'а, ни входа, ни
	// правила — закрепление за WARP откатывается к общему таргету, как пин
	// сервера, покинувшего список.
	s := servers(t, twoServers)
	withPins := build(t, s, []string{"typesafe.ai"}, nil, "", map[string]string{"typesafe.ai": "warp"}, warpProfile())
	assertJSON(t, withPins, `{
	  "log": {"loglevel": "warning"},
	  "inbounds": [
	    {"tag":"http-in","listen":"127.0.0.1","port":10800,"protocol":"http",`+sniff+`},
	    {"tag":"socks-in","listen":"127.0.0.1","port":10801,"protocol":"socks","settings":{"auth":"noauth","udp":true},`+sniff+`},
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
	  "observatory": {"subjectSelector":["sova"],"probeUrl":"https://www.youtube.com/generate_204","probeInterval":"5m","enableConcurrency":true}
	}`)

	// Домен, которого нет в списке, WARP не получает — как и любой другой пин.
	ghost := generic(t, build(t, s, []string{"typesafe.ai"}, nil, "sova-nl", map[string]string{"ghost.example": "warp"}, warpProfile()))
	for _, r := range ghost.(map[string]any)["routing"].(map[string]any)["rules"].([]any) {
		if d := r.(map[string]any)["domain"]; d != nil && strings.Contains(fmt.Sprint(d), "ghost") {
			t.Errorf("a pin routed a domain the list does not carry: %v", r)
		}
	}

	// Единственный сервер без тега: туннель едет через тег, поставленный на копии.
	one := generic(t, build(t, servers(t, `[{"protocol":"vless"}]`), nil, nil, "", nil, warpProfile())).(map[string]any)
	wg := one["outbounds"].([]any)[3].(map[string]any)
	if via := wg["streamSettings"].(map[string]any)["sockopt"].(map[string]any)["dialerProxy"]; via != "sova" {
		t.Errorf("dialerProxy = %v, want the stamped tag", via)
	}
}

func TestBuildIgnoresUnlistedAndEmptyPins(t *testing.T) {
	// Пин без записи в hosts молча маршрутизировал бы домен, которого в
	// списке нет; пустой тег — мусор. Ни то, ни другое в конфиг не попадает.
	got := build(t, servers(t, twoServers), []string{"typesafe.ai"}, nil, "",
		map[string]string{"ghost.example": "sova-nl", "typesafe.ai": ""})
	assertJSON(t, got, `{
	  "log": {"loglevel": "warning"},
	  "inbounds": [
	    {"tag":"http-in","listen":"127.0.0.1","port":10800,"protocol":"http",`+sniff+`},
	    {"tag":"socks-in","listen":"127.0.0.1","port":10801,"protocol":"socks","settings":{"auth":"noauth","udp":true},`+sniff+`},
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
	  "observatory": {"subjectSelector":["sova"],"probeUrl":"https://www.youtube.com/generate_204","probeInterval":"5m","enableConcurrency":true}
	}`)
}
