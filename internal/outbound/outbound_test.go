package outbound

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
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
		{name: "list", content: `[{"tag":"a"},{"tag":"b"}]`, n: 2},
		{name: "single object", content: `{"tag":"a"}`, n: 1},
		{name: "empty list", content: `[]`, wantErr: "no servers in"},
		{name: "not json", content: `{`, wantErr: "cannot read"},
		{name: "scalar", content: `"x"`, wantErr: "not a list of outbounds"},
		{name: "element not an object", content: `[1]`, wantErr: "not a list of outbounds"},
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
		{`{"settings":{"vnext":[{"address":"a.example","port":443}]}}`, "a.example", "443"},
		{`{"settings":{"vnext":[{"address":"a.example","port":"8443"}]}}`, "a.example", "8443"},
		{`{"settings":{"vnext":[{"address":"a.example","port":0}]}}`, "a.example", ""},
		{`{"settings":{"vnext":[{"address":"a.example"}]}}`, "a.example", ""},
		{`{"settings":{"vnext":[{"address":"a.example","port":443},{"address":"ignored","port":1}]}}`, "a.example", "443"},
		{`{"settings":{"vnext":[{}]}}`, "", ""},
		{`{"settings":{"vnext":"not a list"}}`, "", ""},
		{`{}`, "", ""},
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
	servers, err := load(t, `[{"tag":"sova-de","streamSettings":{"network":"grpc","security":"reality"},"mux":{"enabled":true,"concurrency":8}},
		{"tag":"sova-eu-3","streamSettings":{"network":"ws","security":"tls"},"mux":{"enabled":false}}]`)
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
	servers, err := load(t, `[{"tag":"sova-de","mux":{"enabled":true},"settings":{"vnext":[{"port":443}]}},{"tag":"sova-nl"}]`)
	if err != nil {
		t.Fatal(err)
	}
	if got := ValueAt(servers[0], "mux", "enabled"); got != true {
		t.Errorf("ValueAt(mux.enabled) = %#v, want true", got)
	}
	if got := ValueAt(servers[0], "settings", "vnext", "port"); got != nil {
		t.Errorf("ValueAt through a list = %#v, want nil", got)
	}
	if got := ValueAt(nil, "settings", "vnext"); got != nil {
		t.Errorf("ValueAt on a nil map = %#v, want nil", got)
	}
	if !HasTag(servers, "sova-nl") || HasTag(servers, "sova-fr") || HasTag(nil, "sova-de") {
		t.Error("HasTag misjudges the list")
	}
}

func TestCountry(t *testing.T) {
	for tag, want := range map[string]string{
		"sova-de": "de", "sova-eu-12": "eu", "sova-xx": "xx", "direct": "", "": "", "sova-de-x": "de-x",
	} {
		if got := Country(tag); got != want {
			t.Errorf("Country(%q) = %q, want %q", tag, got, want)
		}
	}
}
