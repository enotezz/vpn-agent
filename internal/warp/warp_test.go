package warp

import (
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
)

const (
	peerKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="

	// regAnswer is what Cloudflare answers a registration: the access token
	// among it, which must reach neither a disk nor an error.
	regAnswer = `{"id":"device-1","token":"SECRET-TOKEN","warp_enabled":false,"config":{"client_id":"AAEC",` +
		`"interface":{"addresses":{"v4":"172.16.0.2","v6":"2606:4700:110:8b18:57f:7661:d908:d6ba"}},` +
		`"peers":[{"public_key":"` + peerKey + `","endpoint":{"host":"engage.cloudflareclient.com:2408","v4":"162.159.192.1"}}]}}`
)

// answerWithEndpoint is regAnswer with the endpoint host Cloudflare names:
// with its port, bare, or none at all.
func answerWithEndpoint(host string) string {
	return `{"config":{"client_id":"AAEC","interface":{"addresses":{"v4":"172.16.0.2","v6":"2606:4700:110:8b18:57f:7661:d908:d6ba"}},` +
		`"peers":[{"public_key":"` + peerKey + `","endpoint":{"host":"` + host + `"}}]}}`
}

// seenRequest is the registration the fake API was asked for.
type seenRequest struct {
	method, contentType, clientVersion, userAgent, path, key string
}

// fakeCloudflare stands in for the registration API behind an http proxy: the
// client sends the proxy the absolute-URI form, and warp.example resolves
// nowhere.
func fakeCloudflare(t *testing.T, status int, answer string) (proxy string, seen *seenRequest) {
	t.Helper()
	seen = &seenRequest{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.method, seen.path = r.Method, r.URL.Path
		seen.contentType = r.Header.Get("Content-Type")
		seen.clientVersion = r.Header.Get("CF-Client-Version")
		seen.userAgent = r.Header.Get("User-Agent")
		var body map[string]string
		json.Unmarshal(mustRead(r), &body)
		seen.key = body["key"]
		w.WriteHeader(status)
		io.WriteString(w, answer)
	}))
	t.Cleanup(server.Close)
	old := apiURL
	apiURL = "http://warp.example/v0a2158/reg"
	t.Cleanup(func() { apiURL = old })
	return server.URL, seen
}

func mustRead(r *http.Request) []byte {
	data, _ := io.ReadAll(r.Body)
	return data
}

func testProfile() *Profile {
	return &Profile{
		PrivateKey: "yL0kApRiZW4VFfNkKAQ/nYxnMFT3AH0dfVkj1GAlr1k=",
		Address:    []string{"172.16.0.2/32", "2606:4700:110:81f3:2a5b:3cad:9d4e:9ea6/128"},
		PeerKey:    peerKey,
		Endpoint:   "engage.cloudflareclient.com:2408",
		Reserved:   []int{35, 74, 190},
		Since:      "2026-12-22T13:50:00Z",
	}
}

func TestRegisterMakesTheProfile(t *testing.T) {
	// The device is the key pair this machine generated: what Cloudflare
	// got is the public half of what the profile keeps private.
	proxy, seen := fakeCloudflare(t, http.StatusOK, regAnswer)
	p, err := Register(context.Background(), proxy)
	if err != nil {
		t.Fatal(err)
	}
	if seen.method != "POST" || seen.path != "/v0a2158/reg" || seen.contentType != "application/json; charset=UTF-8" ||
		seen.clientVersion == "" || seen.userAgent == "" {
		t.Errorf("registration request = %+v; want the official client's shape", seen)
	}
	key, err := ecdh.X25519().NewPrivateKey(mustDecode(t, p.PrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	if got := base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()); got != seen.key {
		t.Errorf("the registered key is not the profile's public half: %s vs %s", seen.key, got)
	}
	want := testProfile()
	want.PrivateKey, want.Since = p.PrivateKey, p.Since
	want.Address = []string{"172.16.0.2/32", "2606:4700:110:8b18:57f:7661:d908:d6ba/128"}
	want.Reserved = []int{0, 1, 2} // AAEC decoded: the client id is the reserved bytes
	if !reflect.DeepEqual(p, want) {
		t.Errorf("profile = %+v\nwant %+v", p, want)
	}
	if strings.Contains(p.PrivateKey+strings.Join(p.Address, ""), "SECRET") || p.Since == "" {
		t.Errorf("profile keeps more than the tunnel needs, or no date: %+v", p)
	}
}

func TestRegisterEndpoint(t *testing.T) {
	// Cloudflare names the endpoint with its port: it is taken as given. A
	// doubled port made a tunnel every connection died on.
	for name, want := range map[string]string{
		"engage.cloudflareclient.com:2408": "engage.cloudflareclient.com:2408",
		"engage.cloudflareclient.com":      "engage.cloudflareclient.com:2408",
		"":                                 "engage.cloudflareclient.com:2408",
		"2606:4700:d0::a29f:c001":          "[2606:4700:d0::a29f:c001]:2408",
	} {
		proxy, _ := fakeCloudflare(t, http.StatusOK, answerWithEndpoint(name))
		p, err := Register(context.Background(), proxy)
		if err != nil {
			t.Errorf("%q: %v", name, err)
			continue
		}
		if p.Endpoint != want {
			t.Errorf("endpoint %q → %q, want %q", name, p.Endpoint, want)
		}
	}
}

func TestRegisterRefusedCarriesNoToken(t *testing.T) {
	// A refusal's body carries the access token all the same: the error names
	// the status and nothing else.
	proxy, _ := fakeCloudflare(t, http.StatusForbidden, regAnswer)
	_, err := Register(context.Background(), proxy)
	if err == nil || !strings.Contains(err.Error(), "403") || strings.Contains(err.Error(), "SECRET") {
		t.Errorf("err = %v; want the status without the token", err)
	}
}

func TestRegisterAnswersItCannotBuildFrom(t *testing.T) {
	for name, answer := range map[string]string{
		"not json":       `<html>blocked</html>`,
		"no client id":   `{"config":{"interface":{"addresses":{"v4":"172.16.0.2"}},"peers":[{"public_key":"k"}]}}`,
		"no peers":       `{"config":{"client_id":"AAEC","interface":{"addresses":{"v4":"172.16.0.2"}}}}`,
		"no addresses":   `{"config":{"client_id":"AAEC","peers":[{"public_key":"k"}]}}`,
		"empty peer key": `{"config":{"client_id":"AAEC","interface":{"addresses":{"v4":"172.16.0.2"}},"peers":[{}]}}`,
		"short reserved": `{"config":{"client_id":"AA","interface":{"addresses":{"v4":"172.16.0.2"}},"peers":[{"public_key":"k"}]}}`,
		"not base64":     `{"config":{"client_id":"!!!!","interface":{"addresses":{"v4":"172.16.0.2"}},"peers":[{"public_key":"k"}]}}`,
	} {
		proxy, _ := fakeCloudflare(t, http.StatusOK, answer)
		if _, err := Register(context.Background(), proxy); err == nil {
			t.Errorf("%s: built a profile from %s", name, answer)
		}
	}
}

func TestRegisterNeedsTheProxy(t *testing.T) {
	// The API answers nowhere directly: a dead proxy is an error, and a
	// cancelled run registers nothing.
	old := apiURL
	apiURL = "http://warp.example/v0a2158/reg"
	t.Cleanup(func() { apiURL = old })
	if _, err := Register(context.Background(), "http://127.0.0.1:1"); err == nil {
		t.Error("a dead proxy registered a device")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Register(ctx, "http://127.0.0.1:1"); err == nil {
		t.Error("a cancelled run registered a device")
	}
}

func TestOutboundChainsOverTheServer(t *testing.T) {
	// The tunnel rides one server's outbound: dialerProxy names it. The
	// reserved bytes, the addresses and the keys are the profile's own.
	got := testProfile().Outbound("sova-eu-28")
	want := map[string]any{
		"tag":      "warp",
		"protocol": "wireguard",
		"settings": map[string]any{
			"secretKey": "yL0kApRiZW4VFfNkKAQ/nYxnMFT3AH0dfVkj1GAlr1k=",
			"address":   []string{"172.16.0.2/32", "2606:4700:110:81f3:2a5b:3cad:9d4e:9ea6/128"},
			"peers": []any{map[string]any{
				"publicKey": peerKey, "endpoint": "engage.cloudflareclient.com:2408",
				"allowedIPs": []string{"0.0.0.0/0", "::/0"}, "keepAlive": 25,
			}},
			"reserved": []int{35, 74, 190},
			"mtu":      1280,
		},
		"streamSettings": map[string]any{"sockopt": map[string]any{"dialerProxy": "sova-eu-28"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("outbound = %v\nwant %v", got, want)
	}
	// A preshared key, when Cloudflare hands one out, goes into the peer and
	// into the list of secrets.
	p := testProfile()
	p.PresharedKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
	peer := p.Outbound("sova-md")["settings"].(map[string]any)["peers"].([]any)[0].(map[string]any)
	if peer["preSharedKey"] != p.PresharedKey {
		t.Errorf("peer = %v, want the preshared key", peer)
	}
	if got := p.Secrets(); len(got) != 2 {
		t.Errorf("Secrets = %v, want both keys", got)
	}
	if got := testProfile().Secrets(); len(got) != 1 || got[0] != testProfile().PrivateKey {
		t.Errorf("Secrets = %v, want the private key alone", got)
	}
}

func TestLoadSave(t *testing.T) {
	path := t.TempDir() + "/warp.json"
	if p, err := Load(path); err != nil || p != nil {
		t.Errorf("missing profile: p = %v, err = %v; want none and no error", p, err)
	}
	p := testProfile()
	if err := p.Save(path); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("warp.json mode = %v (%v), want 0600: the private key is the device", info.Mode().Perm(), err)
	}
	if got, err := Load(path); err != nil || !reflect.DeepEqual(got, p) {
		t.Errorf("loaded %+v (%v), want %+v", got, err, p)
	}
	for name, data := range map[string]string{
		"not json":       `{`,
		"no key":         `{"address":["172.16.0.2/32"],"peerKey":"k","endpoint":"e:2408","reserved":[0,0,0]}`,
		"no reserved":    `{"privateKey":"k","address":["172.16.0.2/32"],"peerKey":"k","endpoint":"e:2408"}`,
		"no address":     `{"privateKey":"k","peerKey":"k","endpoint":"e:2408","reserved":[0,0,0]}`,
		"wrong reserved": `{"privateKey":"k","address":["172.16.0.2/32"],"peerKey":"k","endpoint":"e:2408","reserved":[0,0]}`,
		"doubled port":   `{"privateKey":"k","address":["172.16.0.2/32"],"peerKey":"k","endpoint":"engage.cloudflareclient.com:2408:2408","reserved":[0,0,0]}`,
		"bare host":      `{"privateKey":"k","address":["172.16.0.2/32"],"peerKey":"k","endpoint":"engage.cloudflareclient.com","reserved":[0,0,0]}`,
	} {
		os.WriteFile(path, []byte(data), 0o600)
		if got, err := Load(path); err == nil || got != nil {
			t.Errorf("%s: Load = %v, %v; want an error and no profile", name, got, err)
		}
	}
}

func mustDecode(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
