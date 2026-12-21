package subscription

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/outbound"
	"vpn-agent/internal/router"
)

func vless(addr string, port int, network string) string {
	return fmt.Sprintf(`{"protocol":"vless","settings":{"vnext":[{"address":%q,"port":%d,"users":[{"id":"key"}]}]},"streamSettings":{"network":%q}}`, addr, port, network)
}

func entry(remarks, outbound string) string {
	return fmt.Sprintf(`{"remarks":%q,"outbounds":[%s]}`, remarks, outbound)
}

func subscriptionBody(addr string) string {
	return "[" + entry("🇩🇪 Germany", vless(addr, 443, "grpc")) + "]"
}

func tags(servers []outbound.Server) []string {
	var t []string
	for _, s := range servers {
		t = append(t, s.Tag())
	}
	return t
}

func TestParse(t *testing.T) {
	in := "[" + strings.Join([]string{
		entry("🇩🇪 Germany 1", `{"protocol":"freedom"},`+vless("b.example", 443, "grpc")),
		entry("🇷🇺 Russia", vless("r.example", 443, "grpc")),
		entry("Не поддерживается (HWID)", vless("x.example", 443, "ws")),
		entry("🇳🇱 Netherlands", vless("a.example", 8443, "tcp")),
		entry("no flag here", vless("a.example", 443, "tcp")),
		entry("🇩🇪 Germany 2", vless("0.0.0.0", 443, "tcp")),
		entry("🇩🇪 Germany 3", vless("a.example", 80, "ws")),
		entry("empty", `{"protocol":"trojan"}`),
	}[:], ",") + "]"

	servers, err := Parse([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	// Sorted by address, then port as text ("443" < "80" < "8443"), then network;
	// tags numbered in that order.
	want := []string{"sova-xx", "sova-de", "sova-nl", "sova-de-2"}
	if got := tags(servers); !reflect.DeepEqual(got, want) {
		t.Fatalf("tags = %v, want %v", got, want)
	}
	if servers[1]["tag"] != "sova-de" || servers[0]["settings"].(map[string]any)["vnext"].([]any)[0].(map[string]any)["address"] != "a.example" {
		t.Error("tags did not land on the right outbounds")
	}
	// Numbers survive as written.
	if port := servers[0]["settings"].(map[string]any)["vnext"].([]any)[0].(map[string]any)["port"]; port != json.Number("443") {
		t.Errorf("port = %#v, want json.Number 443", port)
	}
}

func TestParseRejects(t *testing.T) {
	for _, tc := range []struct{ name, in, wantErr string }{
		{"not json", "<html>", "ответ не JSON"},
		{"an object, not a list", `{}`, "ответ не JSON"},
		{"empty list", `[]`, "в подписке нет валидных серверов"},
		{"only placeholders", "[" + entry("🇩🇪 Germany", vless("0.0.0.0", 443, "tcp")) + "]", "в подписке нет валидных серверов"},
		{"only ru", "[" + entry("🇷🇺 Russia", vless("r.example", 443, "tcp")) + "]", "в подписке нет валидных серверов"},
	} {
		if _, err := Parse([]byte(tc.in)); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("%s: error = %v, want it to contain %q", tc.name, err, tc.wantErr)
		}
	}
}

func TestParseHWID(t *testing.T) {
	out := []byte("+-o IOPlatformExpertDevice  <class IOPlatformExpertDevice, id 0x100000123, registered, matched, active, busy 0 (0 ms), retain 8>\n    {\n      \"IOPlatformUUID\" = \"1234-ABCD-5678\"\n    }\n")
	if got := parseHWID(out); got != "1234-ABCD-5678" {
		t.Errorf("parseHWID = %q", got)
	}
	if got := parseHWID([]byte("nothing here")); got != "" {
		t.Errorf("parseHWID without the key = %q", got)
	}
}

func TestReadSubURL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub-url")
	os.WriteFile(path, []byte("  https://panel.example/sub?token=1\r\n"), 0o600)
	if got, err := ReadSubURL(path); err != nil || got != "https://panel.example/sub?token=1" {
		t.Errorf("ReadSubURL = %q, %v", got, err)
	}
	if _, err := ReadSubURL(filepath.Join(t.TempDir(), "absent")); err == nil || !strings.Contains(err.Error(), "URL подписки, см. README") {
		t.Errorf("missing file: %v", err)
	}
}

func TestVerdictOf(t *testing.T) {
	a := mustParse(t, subscriptionBody("a.example"))
	same := mustParse(t, subscriptionBody("a.example"))
	rotated := mustParse(t, subscriptionBody("b.example"))
	other := mustParse(t, "["+entry("🇩🇪 Germany", vless("a.example", 8443, "grpc"))+"]")
	for _, tc := range []struct {
		name    string
		current []outbound.Server
		next    []outbound.Server
		want    Verdict
	}{
		{"same list", a, same, Unchanged},
		{"other address", a, rotated, Rotated},
		{"other port", a, other, Changed},
		{"no live list", nil, a, Changed},
	} {
		if got := VerdictOf(tc.current, tc.next); got != tc.want {
			t.Errorf("%s: VerdictOf = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func mustParse(t *testing.T, body string) []outbound.Server {
	t.Helper()
	servers, err := Parse([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	return servers
}

type harness struct {
	paths    *appdir.Paths
	applied  int
	applyErr error
	status   int
	body     string
	hits     int
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	h := &harness{status: http.StatusOK}
	t.Setenv("VPN_SLICE_HOME", t.TempDir())
	h.paths, _ = appdir.New()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.hits++
		if ua, hw := r.Header.Get("User-Agent"), r.Header.Get("X-HWID"); ua != userAgent || hw != "HWID-TEST" {
			http.Error(w, fmt.Sprintf("headers %q %q", ua, hw), http.StatusBadRequest)
			return
		}
		w.WriteHeader(h.status)
		w.Write([]byte(h.body))
	}))
	t.Cleanup(srv.Close)
	os.WriteFile(h.paths.SubURL, []byte(srv.URL+"\n"), 0o600)
	return h
}

func (h *harness) options(dryRun bool) Options {
	return Options{
		DryRun: dryRun,
		apply: func(_, _ io.Writer) error {
			h.applied++
			return h.applyErr
		},
		hardwareID: func() (string, error) { return "HWID-TEST", nil },
	}
}

func (h *harness) run(t *testing.T, dryRun bool) (out, errOut string, err error) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	err = Update(h.paths, h.options(dryRun), &stdout, &stderr)
	return stdout.String(), stderr.String(), err
}

func (h *harness) setCurrent(t *testing.T, body string, age time.Duration) []byte {
	t.Helper()
	WriteServers(h.paths.Servers, mustParse(t, body))
	if age > 0 {
		old := time.Now().Add(-age)
		os.Chtimes(h.paths.Servers, old, old)
	}
	data, _ := os.ReadFile(h.paths.Servers)
	return data
}

// leftovers lists the staging files Update must not leave behind.
func (h *harness) leftovers(t *testing.T) []string {
	t.Helper()
	var names []string
	entries, _ := os.ReadDir(h.paths.Dir)
	for _, e := range entries {
		if name := e.Name(); name != "sub-url" && name != "lock" {
			names = append(names, name)
		}
	}
	return names
}

func TestUpdateAppliesNewList(t *testing.T) {
	h := newHarness(t)
	h.body = subscriptionBody("a.example")

	out, _, err := h.run(t, false)
	if err != nil || out != "sub-update: список серверов обновлён и применён\n" {
		t.Fatalf("out = %q, err = %v", out, err)
	}
	if h.applied != 1 || h.hits != 1 {
		t.Errorf("applied %d times after %d requests; want 1 and 1", h.applied, h.hits)
	}
	servers, err := outbound.Load(h.paths.Servers)
	if err != nil || !reflect.DeepEqual(tags(servers), []string{"sova-de"}) {
		t.Errorf("server.json = %v, %v", tags(servers), err)
	}
	if info, _ := os.Stat(h.paths.Servers); info.Mode().Perm() != 0o600 {
		t.Errorf("server.json mode = %v, want 0600", info.Mode().Perm())
	}
	if got := h.leftovers(t); !reflect.DeepEqual(got, []string{"server.json"}) {
		t.Errorf("directory holds %v, want only server.json", got)
	}
}

func TestUpdateSkipsIdenticalList(t *testing.T) {
	h := newHarness(t)
	h.setCurrent(t, subscriptionBody("a.example"), 0)
	h.body = subscriptionBody("a.example")

	out, _, err := h.run(t, false)
	if err != nil || out != "sub-update: без изменений\n" || h.applied != 0 {
		t.Errorf("out = %q, err = %v, applied %d", out, err, h.applied)
	}
	if got := h.leftovers(t); !reflect.DeepEqual(got, []string{"server.json"}) {
		t.Errorf("directory holds %v", got)
	}
}

func TestUpdateSkipsFreshAddressRotation(t *testing.T) {
	h := newHarness(t)
	before := h.setCurrent(t, subscriptionBody("a.example"), time.Hour)
	h.body = subscriptionBody("b.example")

	out, _, err := h.run(t, false)
	want := "sub-update: без изменений (в подписке только ротация адресов)\n"
	if err != nil || out != want || h.applied != 0 {
		t.Errorf("out = %q, err = %v, applied %d", out, err, h.applied)
	}
	if after, _ := os.ReadFile(h.paths.Servers); !bytes.Equal(before, after) {
		t.Error("a skipped rotation rewrote server.json")
	}
}

func TestUpdateTakesStaleAddressRotation(t *testing.T) {
	h := newHarness(t)
	h.setCurrent(t, subscriptionBody("a.example"), 8*24*time.Hour)
	h.body = subscriptionBody("b.example")

	if _, _, err := h.run(t, false); err != nil || h.applied != 1 {
		t.Fatalf("err = %v, applied %d; want nil and 1", err, h.applied)
	}
	servers, _ := outbound.Load(h.paths.Servers)
	if addr := servers[0]["settings"].(map[string]any)["vnext"].([]any)[0].(map[string]any)["address"]; addr != "b.example" {
		t.Errorf("address = %v, want b.example", addr)
	}
}

func TestUpdateDryRunLeavesCandidate(t *testing.T) {
	h := newHarness(t)
	h.body = subscriptionBody("a.example")

	out, _, err := h.run(t, true)
	if err != nil || !strings.Contains(out, "dry run: список изменён, кандидат оставлен в "+h.paths.ServersNew) {
		t.Fatalf("out = %q, err = %v", out, err)
	}
	if h.applied != 0 || fileExists(h.paths.Servers) || !fileExists(h.paths.ServersNew) {
		t.Error("dry run touched the live list or the router")
	}
}

func TestUpdateKeepsListWhenFetchFails(t *testing.T) {
	h := newHarness(t)
	before := h.setCurrent(t, subscriptionBody("a.example"), 0)
	h.status = http.StatusServiceUnavailable
	h.body = "try later"

	_, _, err := h.run(t, false)
	if err == nil || !strings.Contains(err.Error(), "запрос подписки не удался: HTTP 503") {
		t.Fatalf("err = %v", err)
	}
	if h.applied != 0 {
		t.Error("a failed fetch reached the router")
	}
	if after, _ := os.ReadFile(h.paths.Servers); !bytes.Equal(before, after) {
		t.Error("a failed fetch rewrote server.json")
	}
	if got := h.leftovers(t); !reflect.DeepEqual(got, []string{"server.json"}) {
		t.Errorf("directory holds %v", got)
	}
}

func TestUpdateRejectsBadAnswers(t *testing.T) {
	for _, tc := range []struct{ name, body, wantErr string }{
		{"empty", "", "пустой ответ"},
		{"not json", "<html>", "ответ не JSON"},
		{"no valid servers", `[]`, "в подписке нет валидных серверов"},
	} {
		h := newHarness(t)
		before := h.setCurrent(t, subscriptionBody("a.example"), 0)
		h.body = tc.body

		_, _, err := h.run(t, false)
		if err == nil || !strings.Contains(err.Error(), tc.wantErr) || h.applied != 0 {
			t.Errorf("%s: err = %v, applied %d", tc.name, err, h.applied)
		}
		if after, _ := os.ReadFile(h.paths.Servers); !bytes.Equal(before, after) {
			t.Errorf("%s: server.json rewritten", tc.name)
		}
		if got := h.leftovers(t); !reflect.DeepEqual(got, []string{"server.json"}) {
			t.Errorf("%s: directory holds %v", tc.name, got)
		}
	}
}

func TestFetchErrorCarriesNoToken(t *testing.T) {
	// The subscription URL is a personal token, and the error ends up in a
	// world-readable log: net/http embeds the URL unless it is unwrapped.
	srv := httptest.NewServer(http.NotFoundHandler())
	sub := srv.URL + "/sub?token=S3CRET-TOKEN"
	srv.Close()

	if _, err := Fetch(sub, "HWID"); err == nil || strings.Contains(err.Error(), "S3CRET-TOKEN") || strings.Contains(err.Error(), srv.URL) {
		t.Fatalf("Fetch error = %v; want it without the URL", err)
	}
	h := newHarness(t)
	os.WriteFile(h.paths.SubURL, []byte(sub), 0o600)
	_, _, err := h.run(t, false)
	if err == nil || !strings.HasPrefix(err.Error(), "запрос подписки не удался: ") || strings.Contains(err.Error(), "S3CRET") || h.applied != 0 {
		t.Fatalf("Update error = %v, applied %d", err, h.applied)
	}
}

func TestUpdateRestoresListWhenApplyFails(t *testing.T) {
	h := newHarness(t)
	before := h.setCurrent(t, subscriptionBody("a.example"), 8*24*time.Hour)
	h.body = "[" + entry("🇩🇪 Germany", vless("a.example", 8443, "grpc")) + "]"
	h.applyErr = errors.New("router did not come up")

	_, errOut, err := h.run(t, false)
	if err == nil || !strings.Contains(errOut, "новый список серверов отвергнут, прежний список оставлен") {
		t.Fatalf("err = %v, stderr = %q", err, errOut)
	}
	if after, _ := os.ReadFile(h.paths.Servers); !bytes.Equal(before, after) {
		t.Error("the rejected list stayed in place")
	}
	// The rotation window reads the age of the list: a rollback must not reset it.
	if info, err := os.Stat(h.paths.Servers); err != nil || time.Since(info.ModTime()) < 7*24*time.Hour {
		t.Errorf("server.json is %v old after the rollback, want its original 8 days", err)
	}
	if got := h.leftovers(t); !reflect.DeepEqual(got, []string{"server.json"}) {
		t.Errorf("directory holds %v", got)
	}
}

func TestUpdateReplacesASingleObjectList(t *testing.T) {
	// The old tools accepted a hand-written single outbound; the fetched list
	// replaced it and normalised the file to a list. Same here.
	h := newHarness(t)
	h.body = subscriptionBody("a.example")
	single, _ := json.Marshal(mustParse(t, subscriptionBody("a.example"))[0])
	os.WriteFile(h.paths.Servers, single, 0o600)

	if out, _, err := h.run(t, false); err != nil || h.applied != 1 || !strings.Contains(out, "обновлён и применён") {
		t.Fatalf("out = %q, err = %v, applied %d", out, err, h.applied)
	}
	if servers, err := outbound.Load(h.paths.Servers); err != nil || len(servers) != 1 || !isList(h.paths.Servers) {
		t.Errorf("server.json is not a one-server list: %v, %v", servers, err)
	}
}

func TestUpdateRemovesListWhenFirstApplyFails(t *testing.T) {
	h := newHarness(t)
	h.body = subscriptionBody("a.example")
	h.applyErr = errors.New("router did not come up")

	_, errOut, err := h.run(t, false)
	if err == nil || !strings.Contains(errOut, "списка до этого не было, файл удалён") {
		t.Fatalf("err = %v, stderr = %q", err, errOut)
	}
	if got := h.leftovers(t); len(got) != 0 {
		t.Errorf("directory holds %v, want nothing", got)
	}
}

func TestUpdateNeedsSubURL(t *testing.T) {
	h := newHarness(t)
	os.Remove(h.paths.SubURL)
	if _, _, err := h.run(t, false); err == nil || !strings.Contains(err.Error(), "URL подписки") {
		t.Fatalf("err = %v", err)
	}
	if h.hits != 0 {
		t.Error("a request went out without a subscription URL")
	}
}

func TestUpdateRotatesOversizedLogFirst(t *testing.T) {
	h := newHarness(t)
	saved := router.RotateThreshold
	t.Cleanup(func() { router.RotateThreshold = saved })
	router.RotateThreshold = 10
	os.WriteFile(h.paths.Log, []byte("0123456789!"), 0o644)
	h.body = subscriptionBody("a.example")

	if _, _, err := h.run(t, true); err != nil || h.applied != 0 {
		t.Errorf("dry run: err = %v, applied %d; want none: a rehearsal must not restart the router", err, h.applied)
	}
	if _, _, err := h.run(t, false); err != nil || h.applied != 2 {
		t.Errorf("err = %v, applied %d; want nil and 2 (rotation, then the new list)", err, h.applied)
	}
}
