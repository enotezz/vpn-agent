package jev

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/outbound"
	"vpn-agent/internal/pin"
	"vpn-agent/internal/probe"
	"vpn-agent/internal/selector"
)

func sandbox(t *testing.T) *appdir.Paths {
	t.Helper()
	t.Setenv("VPN_SLICE_HOME", t.TempDir())
	t.Setenv("TYPESAFE_API_KEY", "")
	paths, err := appdir.New()
	if err != nil {
		t.Fatal(err)
	}
	return paths
}

// jevOf is a Jev endpoint of the test's: it records the authorization and
// the body of the request and answers one choice.
func jevOf(t *testing.T, answer string, auth, body *string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*auth = r.Header.Get("Authorization")
		data, _ := io.ReadAll(r.Body)
		*body = string(data)
		w.Write([]byte(answer))
	}))
	t.Cleanup(srv.Close)
	t.Setenv("VPN_SLICE_JEV_URL", srv.URL)
}

func deciderRequest(paths *appdir.Paths) selector.Request {
	return selector.Request{
		Paths:   paths,
		Policy:  "the policy of the test",
		Options: []outbound.Server{{"tag": "sova-de", "protocol": "vless"}},
		Metrics: map[string]probe.TCP{"sova-de": {Samples: 3, Avg: 40}},
		State:   &pin.State{History: map[string]*pin.Stats{}},
	}
}

func TestDeciderReadsKeyFile(t *testing.T) {
	paths := sandbox(t)
	if err := os.WriteFile(paths.APIKey, []byte("file-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var auth, body string
	jevOf(t, `{"answers":{"question":{"type":"choice","choice":"sova-de","confidence":0.9,"probabilities":{"sova-de":0.9,"sova-nl":0.1}}}}`, &auth, &body)
	d, err := (Decider{}).Decide(context.Background(), deciderRequest(paths))
	want := selector.Decision{Tag: "sova-de", Confidence: 0.9, Probabilities: map[string]float64{"sova-de": 0.9, "sova-nl": 0.1}}
	if err != nil || !reflect.DeepEqual(d, want) {
		t.Fatalf("Decide = %+v, %v; want %+v", d, err, want)
	}
	if auth != "Bearer file-key" {
		t.Errorf("Authorization = %q, want the file's key", auth)
	}
	for _, want := range []string{`"priorities":"the policy of the test"`, `"criteria":{"sova-de":{`, `"country":"de"`, `"avg":40`} {
		if !strings.Contains(body, want) {
			t.Errorf("the request lacks %s: %s", want, body)
		}
	}
}

func TestDeciderWithoutKeyNamesTheFile(t *testing.T) {
	paths := sandbox(t)
	var nobody, nothing string
	jevOf(t, `{}`, &nobody, &nothing)
	_, err := (Decider{}).Decide(context.Background(), deciderRequest(paths))
	if err == nil || err.Error() != "нет ключа TypeSafe AI: задайте TYPESAFE_API_KEY или создайте "+paths.APIKey {
		t.Fatalf("err = %v; want the line naming the key file", err)
	}
}

func TestDeciderWithoutEndpointNamesTheFile(t *testing.T) {
	paths := sandbox(t)
	os.WriteFile(paths.APIKey, []byte("file-key\n"), 0o600)
	os.Unsetenv("VPN_SLICE_JEV_URL")
	_, err := (Decider{}).Decide(context.Background(), deciderRequest(paths))
	if err == nil || !strings.Contains(err.Error(), paths.JevURL) {
		t.Fatalf("err = %v; want the line naming the endpoint file", err)
	}
}

func TestAPIKey(t *testing.T) {
	paths := sandbox(t)
	os.WriteFile(paths.APIKey, []byte(" file-key \n"), 0o600)
	if key, err := APIKey(paths); err != nil || key != "file-key" {
		t.Errorf("APIKey from file = %q, %v", key, err)
	}
	t.Setenv("TYPESAFE_API_KEY", "env-key")
	if key, _ := APIKey(paths); key != "env-key" {
		t.Errorf("APIKey from env = %q", key)
	}
	t.Setenv("TYPESAFE_API_KEY", "")
	os.Remove(paths.APIKey)
	if _, err := APIKey(paths); err == nil || !strings.Contains(err.Error(), paths.APIKey) {
		t.Errorf("APIKey without any source = %v", err)
	}
}

func TestBaseURL(t *testing.T) {
	t.Setenv("VPN_SLICE_HOME", "")
	t.Setenv("HOME", t.TempDir()) // live mode, under a home of the test's
	os.Unsetenv("VPN_SLICE_JEV_URL")
	t.Setenv("VPN_SLICE_JEV_URL", "http://127.0.0.1:1")
	paths := appdir.At(t.TempDir())
	if got, err := BaseURL(paths); err == nil {
		t.Errorf("live directory took the environment: %q", got)
	}
	const endpoint = "https://jev.example.com"
	if err := os.WriteFile(paths.JevURL, []byte(endpoint+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := BaseURL(paths); err != nil || got != endpoint {
		t.Errorf("live endpoint = %q, %v; want %q", got, err, endpoint)
	}
	t.Setenv("VPN_SLICE_HOME", t.TempDir())
	if got, err := BaseURL(paths); err != nil || got != "http://127.0.0.1:1" {
		t.Errorf("sandbox endpoint = %q, %v; want the environment's", got, err)
	}
	os.Remove(paths.JevURL)
	os.Unsetenv("VPN_SLICE_JEV_URL") // unset: the sandbox file decides when the environment is silent
	sandbox := appdir.At(os.Getenv("VPN_SLICE_HOME"))
	if err := os.WriteFile(sandbox.JevURL, []byte(endpoint+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := BaseURL(sandbox); err != nil || got != endpoint {
		t.Errorf("sandbox file endpoint = %q, %v; want %q", got, err, endpoint)
	}
}
