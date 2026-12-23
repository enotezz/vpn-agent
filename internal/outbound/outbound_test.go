package outbound

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vpn-agent/internal/config"
)

func write(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "server.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func load(t *testing.T, content string) ([]Server, error) {
	t.Helper()
	return Load(write(t, content))
}

func TestLoad(t *testing.T) {
	tests := []struct {
		name    string
		content string
		n       int
		wantErr string
	}{
		{name: "list", content: `[{"tag":"a","protocol":"vless"},{"tag":"b","protocol":"vless"}]`, n: 2},
		{name: "single object", content: `{"tag":"a","protocol":"vless"}`, n: 1},
		{name: "untagged", content: `[{"protocol":"vless"}]`, n: 1},
		{name: "empty list", content: `[]`, wantErr: "no servers in"},
		{name: "not json", content: `{`, wantErr: "cannot read"},
		{name: "scalar", content: `"x"`, wantErr: "not a list of outbounds"},
		{name: "element not an object", content: `[1]`, wantErr: "not a list of outbounds"},
		// A map-shaped server gives nothing back when a field is missing:
		// the shape is checked at the door instead.
		{name: "no protocol", content: `[{"tag":"a"}]`, wantErr: "an outbound without protocol"},
		{name: "empty protocol", content: `[{"tag":"a","protocol":""}]`, wantErr: "an outbound without protocol"},
		{name: "duplicate tag", content: `[{"tag":"a","protocol":"vless"},{"tag":"a","protocol":"vless"}]`, wantErr: "tag a names two servers"},
	}
	for _, tc := range tests {
		servers, err := load(t, tc.content)
		switch {
		case tc.wantErr != "":
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("%s: error = %v, want it to contain %q", tc.name, err, tc.wantErr)
			}
		case err != nil || len(servers) != tc.n:
			t.Errorf("%s: got %d servers, %v; want %d", tc.name, len(servers), err, tc.n)
		}
	}
	if _, err := Load(filepath.Join(t.TempDir(), "missing.json")); err == nil || !strings.Contains(err.Error(), "cannot read") {
		t.Errorf("missing file: error = %v, want it to contain %q", err, "cannot read")
	}
}

func TestEndpoint(t *testing.T) {
	tests := []struct{ server, addr, port string }{
		{`{"protocol":"vless","settings":{"vnext":[{"address":"a.example","port":443}]}}`, "a.example", "443"},
		{`{"protocol":"vless","settings":{"vnext":[{"address":"a.example","port":"8443"}]}}`, "a.example", "8443"},
		{`{"protocol":"vless","settings":{"vnext":[{"address":"a.example","port":0}]}}`, "a.example", ""},
		{`{"protocol":"vless","settings":{"vnext":[{"address":"a.example"}]}}`, "a.example", ""},
		{`{"protocol":"vless","settings":{"vnext":[{"address":"a.example","port":443},{"address":"ignored","port":1}]}}`, "a.example", "443"},
		{`{"protocol":"vless","settings":{"vnext":[{}]}}`, "", ""},
		{`{"protocol":"vless","settings":{"vnext":"not a list"}}`, "", ""},
		{`{"protocol":"vless"}`, "", ""},
	}
	for _, tc := range tests {
		servers, err := load(t, "["+tc.server+"]")
		if err != nil {
			t.Fatal(err)
		}
		addr, port := servers[0].Endpoint()
		if addr != tc.addr || port != tc.port {
			t.Errorf("Endpoint(%s) = %q, %q; want %q, %q", tc.server, addr, port, tc.addr, tc.port)
		}
	}
}

func TestFeatures(t *testing.T) {
	servers, err := load(t, `[{"tag":"sova-de","protocol":"vless","streamSettings":{"network":"grpc","security":"reality"},"mux":{"enabled":true,"concurrency":8}},
		{"tag":"sova-eu-3","protocol":"vless","streamSettings":{"network":"ws","security":"tls"},"mux":{"enabled":false}}]`)
	if err != nil {
		t.Fatal(err)
	}
	a, b := servers[0], servers[1]
	if a.Tag() != "sova-de" || a.Network() != "grpc" || a.Security() != "reality" || !a.MuxEnabled() {
		t.Errorf("first server: %q %q %q mux=%v", a.Tag(), a.Network(), a.Security(), a.MuxEnabled())
	}
	if b.Network() != "ws" || b.Security() != "tls" || b.MuxEnabled() {
		t.Errorf("second server: %q %q mux=%v", b.Network(), b.Security(), b.MuxEnabled())
	}
}

func TestValueAtAndHasTag(t *testing.T) {
	servers, err := load(t, `[{"tag":"sova-de","protocol":"vless","mux":{"enabled":true},"settings":{"vnext":[{"port":443}]}},{"tag":"sova-nl","protocol":"vless"}]`)
	if err != nil {
		t.Fatal(err)
	}
	if got := valueAt(servers[0], "mux", "enabled"); got != true {
		t.Errorf("valueAt(mux.enabled) = %#v, want true", got)
	}
	if got := valueAt(servers[0], "settings", "vnext", "port"); got != nil {
		t.Errorf("valueAt through a list = %#v, want nil", got)
	}
	if got := valueAt(nil, "settings", "vnext"); got != nil {
		t.Errorf("valueAt on a nil map = %#v, want nil", got)
	}
	if !HasTag(servers, "sova-nl") || HasTag(servers, "sova-fr") || HasTag(nil, "sova-de") {
		t.Error("HasTag misjudges the list")
	}
	if got := ByTag(servers, "sova-de"); got == nil || got.Tag() != "sova-de" {
		t.Error("ByTag does not find a listed tag")
	}
	if ByTag(servers, "sova-fr") != nil {
		t.Error("ByTag found a tag that is not in the list")
	}
}

const (
	uuidDE = "6ba7b810-9dad-11d1-80b4-00c04fd430ca"
	uuidNL = "11111111-9dad-11d1-80b4-00c04fd430ca"
)

// vless renders one vless outbound: the same user behind a given address.
func vless(tag, id, addr string) string {
	return `{"tag":"` + tag + `","protocol":"vless","settings":{"vnext":[{"address":"` + addr + `","port":443,"users":[{"id":"` + id + `","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"tls"}}`
}

func one(t *testing.T, server string) Server {
	t.Helper()
	servers, err := load(t, "["+server+"]")
	if err != nil {
		t.Fatal(err)
	}
	return servers[0]
}

func TestIdentityIgnoresAddressAndTag(t *testing.T) {
	de := one(t, vless("sova-de", uuidDE, "de.example"))
	// The panel rotated the address and the subscription renumbered the tag.
	renumbered := one(t, vless("sova-de-2", uuidDE, "nl.example"))
	other := one(t, vless("sova-de", uuidNL, "de.example"))
	if id := Identity(de); id == "" || id != Identity(renumbered) {
		t.Errorf("identity: de=%q renumbered=%q; want one value for one server behind other addresses and tags", id, Identity(renumbered))
	}
	if Identity(de) == Identity(other) || Identity(de) == Identity(nil) {
		t.Error("another user id, or no server, shares the identity")
	}
	if addr, port := de.Endpoint(); de.Tag() != "sova-de" || addr != "de.example" || port != "443" {
		t.Error("Identity rewrote the server")
	}
	// The key order of the source does not matter.
	reordered, err := load(t, `[{"streamSettings":{"security":"tls","network":"tcp"},"settings":{"vnext":[{"users":[{"encryption":"none","id":"`+uuidDE+`"}],"port":443,"address":"de.example"}]},"protocol":"vless","tag":"sova-de"}]`)
	if err != nil {
		t.Fatal(err)
	}
	if Identity(reordered[0]) != Identity(de) {
		t.Error("key order changed the identity")
	}
}

func TestHasServer(t *testing.T) {
	servers := []Server{one(t, vless("sova-de", uuidDE, "de.example"))}
	// No identity recorded (a pin from before identities were kept): the
	// tag alone decides, as it always did.
	if !HasServer(servers, "sova-de", "") || HasServer(servers, "sova-fr", "") {
		t.Error("tag-only lookup misjudges the list")
	}
	if !HasServer(servers, "sova-de", Identity(servers[0])) {
		t.Error("the server's own identity does not match")
	}
	// The tag was renumbered onto another server: not the pinned one.
	if HasServer(servers, "sova-de", "somebody-else") {
		t.Error("a tag naming another server passed for the pinned one")
	}
}

func TestSecrets(t *testing.T) {
	s := one(t, `{"tag":"sova-de","protocol":"vless","settings":{"vnext":[{"address":"de.example","port":443,"users":[{"id":"`+uuidDE+`","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"reality","realitySettings":{"publicKey":"PUBKEY-0123456789abcdef","shortId":"ab","password":"pw-123456","secretKey":"SECRET-KEY-0123","preSharedKey":"PSK-0123456789"}},"mux":{"concurrency":8}}`)
	got := Secrets(s)
	want := []string{uuidDE, "PUBKEY-0123456789abcdef", "ab", "pw-123456", "SECRET-KEY-0123", "PSK-0123456789"}
	if len(got) != len(want) {
		t.Fatalf("Secrets = %q, want %q", got, want)
	}
	for _, w := range want {
		if !contains(got, w) {
			t.Errorf("Secrets lacks %q: %q", w, got)
		}
	}
	for _, g := range got {
		if g == "sova-de" || g == "de.example" || g == "vless" {
			t.Errorf("Secrets carries something that is not a credential: %q", g)
		}
	}
	if len(Secrets(Server{"tag": "x", "protocol": "vless", "id": "ab"})) != 0 || len(Secrets(nil)) != 0 {
		t.Error("a two-character id is not worth hiding, and neither is a nil server")
	}
	// A key that merely contains a secret's name is no secret.
	if got := Secrets(Server{"protocol": "vless", "passwordHash": "hash-of-nothing", "id": ""}); len(got) != 0 {
		t.Errorf("Secrets = %q", got)
	}
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func TestCountry(t *testing.T) {
	for tag, want := range map[string]string{
		"sova-de": "de", "sova-eu-12": "eu", "sova-xx": "xx", "direct": "", "": "", "sova-de-x": "de-x",
	} {
		if got := Country(tag); got != want {
			t.Errorf("Country(%q) = %q, want %q", tag, got, want)
		}
	}
	if prefix := config.Get().Xray.ServerTagPrefix; prefix != "sova" {
		t.Errorf("xray.server_tag_prefix = %q; the tags of every server depend on it", prefix)
	}
}
