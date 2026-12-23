package subscription

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/config"
	"vpn-agent/internal/outbound"
	"vpn-agent/internal/slice"
)

// freeLoopbackPort returns a loopback port nothing listens on: that of a
// listener closed at once.
func freeLoopbackPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port
}

func vless(addr string, port int, network string) string {
	return fmt.Sprintf(`{"protocol":"vless","settings":{"vnext":[{"address":%q,"port":%d,"users":[{"id":"key"}]}]},"streamSettings":{"network":%q}}`, addr, port, network)
}

func vlessID(addr string, id string) string {
	return fmt.Sprintf(`{"protocol":"vless","settings":{"vnext":[{"address":%q,"port":443,"users":[{"id":%q}]}]},"streamSettings":{"network":"tcp"}}`, addr, id)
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

func TestParseIsStableAgainstReorderAndAddition(t *testing.T) {
	// Two servers behind one endpoint are told apart by what they are: the
	// order upstream must not swap their tags.
	first := "[" + entry("🇩🇪 A", vlessID("de.example", "11111111-9dad-11d1-80b4-00c04fd430ca")) + "," + entry("🇩🇪 B", vlessID("de.example", "22222222-9dad-11d1-80b4-00c04fd430ca")) + "]"
	second := "[" + entry("🇩🇪 B", vlessID("de.example", "22222222-9dad-11d1-80b4-00c04fd430ca")) + "," + entry("🇩🇪 A", vlessID("de.example", "11111111-9dad-11d1-80b4-00c04fd430ca")) + "]"
	a, b := mustParse(t, first), mustParse(t, second)
	for i := range a {
		if a[i]["tag"] != b[i]["tag"] || a[i]["settings"].(map[string]any)["vnext"].([]any)[0].(map[string]any)["users"].([]any)[0].(map[string]any)["id"] != b[i]["settings"].(map[string]any)["vnext"].([]any)[0].(map[string]any)["users"].([]any)[0].(map[string]any)["id"] {
			t.Fatalf("tags = %v vs %v: the same servers got different tags", tags(a), tags(b))
		}
	}
	// A third key sort: the network.
	ws := "[" + entry("🇩🇪 W", vless("de.example", 443, "ws")) + "," + entry("🇩🇪 G", vless("de.example", 443, "grpc")) + "]"
	if got := tags(mustParse(t, ws)); !reflect.DeepEqual(got, []string{"sova-de", "sova-de-2"}) {
		t.Errorf("tags = %v; grpc sorts before ws", got)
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
	for name, content := range map[string]string{
		"control char":   "https://panel.example/\x7fS3CRET\n",
		"two lines":      "https://panel.example/sub?token=S3CRET\nhttps://panel.example/other\n",
		"commented line": "# panel\nhttps://panel.example/sub?token=S3CRET\n",
		"empty":          "\n",
	} {
		os.WriteFile(path, []byte(content), 0o600)
		if _, err := ReadSubURL(path); err == nil || strings.Contains(err.Error(), "S3CRET") {
			t.Errorf("%s: err = %v, want an error that does not quote the file", name, err)
		}
	}
	os.WriteFile(path, []byte("http://panel.example/sub?token=S3CRET\n"), 0o600)
	if _, err := ReadSubURL(path); err == nil || !strings.Contains(err.Error(), "https://") || strings.Contains(err.Error(), "S3CRET") {
		t.Errorf("plain http: err = %v, want it refused", err)
	}
	os.WriteFile(path, []byte("\uFEFF  https://panel.example/sub?token=1  \n\n"), 0o600)
	if got, err := ReadSubURL(path); err != nil || got != "https://panel.example/sub?token=1" {
		t.Errorf("BOM stripped: ReadSubURL = %q, %v", got, err)
	}
}

func TestVerdictOf(t *testing.T) {
	a := mustParse(t, subscriptionBody("a.example"))
	same := mustParse(t, subscriptionBody("a.example"))
	rotated := mustParse(t, subscriptionBody("b.example"))
	other := mustParse(t, "["+entry("🇩🇪 Germany", vless("a.example", 8443, "grpc"))+"]")
	// Two servers swap addresses: a rotation that renumbers.
	pair := func(first, second string) string {
		return "[" + entry("🇩🇪 One", vlessID(first, "11111111-9dad-11d1-80b4-00c04fd430ca")) + "," + entry("🇩🇪 Two", vlessID(second, "22222222-9dad-11d1-80b4-00c04fd430ca")) + "]"
	}
	swapped := mustParse(t, pair("b.example", "a.example"))
	added := mustParse(t, "["+entry("🇩🇪 Germany", vless("a.example", 443, "grpc"))+","+entry("🇩🇪 Germany 2", vless("c.example", 443, "grpc"))+"]")
	for _, tc := range []struct {
		name    string
		current []outbound.Server
		next    []outbound.Server
		want    Verdict
	}{
		{"same list", a, same, Unchanged},
		{"other address", a, rotated, Rotated},
		{"renumbered rotation", mustParse(t, pair("a.example", "b.example")), swapped, Rotated},
		{"other port", a, other, Changed},
		{"one more server", a, added, Changed},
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
	redirect string // a Location for the panel to answer with
	alive    bool   // what the liveness check reports
	force    bool
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	h := &harness{status: http.StatusOK, alive: true}
	t.Setenv("VPN_SLICE_HOME", t.TempDir())
	h.paths, _ = appdir.New()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.hits++
		if ua, hw := r.Header.Get("User-Agent"), r.Header.Get("X-HWID"); ua != config.Get().Links.UserAgent || hw != "HWID-TEST" {
			http.Error(w, fmt.Sprintf("headers %q %q", ua, hw), http.StatusBadRequest)
			return
		}
		if h.redirect != "" {
			http.Redirect(w, r, h.redirect, http.StatusFound)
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
		Force:  h.force,
		apply: func(_ *appdir.Paths, _, _ io.Writer) error {
			h.applied++
			return h.applyErr
		},
		Source: SOVA{hardwareID: func() (string, error) { return "HWID-TEST", nil }},
		alive:  func([]outbound.Server) bool { return h.alive },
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
		if name := e.Name(); name != "sub-url" && name != "lock" && name != "hosts" && name != "config.json" && name != "xray-path" {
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

func TestUpdateTakesAFreshRotationWhenTheOldAddressesStoppedWorking(t *testing.T) {
	// The weekly window is for a DNS pool whose old addresses still serve.
	// A provider that moved cannot wait: dead current servers, a clock-skewed
	// age, or --force take it at once.
	pair := func(first, second string) string {
		return "[" + entry("🇩🇪 A", vless(first, 443, "grpc")) + "," + entry("🇩🇪 B", vless(second, 443, "grpc")) + "]"
	}
	for name, tc := range map[string]struct {
		body    string // the fetched list, against a live [a.example, b.example]
		arrange func(h *harness)
	}{
		"all current servers dead": {pair("c.example", "b.example"), func(h *harness) { h.alive = false }},
		"list dated in the future": {pair("c.example", "b.example"), func(h *harness) {
			ahead := time.Now().Add(24 * time.Hour)
			os.Chtimes(h.paths.Servers, ahead, ahead)
		}},
		"--force": {pair("c.example", "b.example"), func(h *harness) { h.force = true }},
	} {
		h := newHarness(t)
		h.setCurrent(t, pair("a.example", "b.example"), time.Hour)
		h.body = tc.body
		tc.arrange(h)
		if out, _, err := h.run(t, false); err != nil || h.applied != 1 {
			t.Errorf("%s: out = %q, err = %v, applied %d; want the rotation taken at once", name, out, err, h.applied)
		}
	}
	// The pool case stays put: old addresses alive and one of them still in
	// the new list.
	h := newHarness(t)
	h.setCurrent(t, pair("a.example", "b.example"), time.Hour)
	h.body = pair("c.example", "b.example")
	if out, _, err := h.run(t, false); err != nil || h.applied != 0 || !strings.Contains(out, "только ротация адресов") {
		t.Errorf("pool: out = %q, err = %v, applied %d; want the rotation to wait", out, err, h.applied)
	}
}

func TestUpdateDryRunLeavesCandidate(t *testing.T) {
	h := newHarness(t)
	h.body = subscriptionBody("a.example")

	out, _, err := h.run(t, true)
	if err != nil || !strings.Contains(out, "dry run: список изменён, кандидат оставлен в "+h.paths.ServersNew) {
		t.Fatalf("out = %q, err = %v", out, err)
	}
	if h.applied != 0 || appdir.FileExists(h.paths.Servers) || !appdir.FileExists(h.paths.ServersNew) {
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
	// A URL http.NewRequest itself refuses used to come back wrapped with
	// the URL inside; it now comes back as a plain refusal.
	if _, err := Fetch("https://panel.example/\x7fTOKEN-123", "HWID"); err == nil || strings.Contains(err.Error(), "TOKEN-123") || strings.Contains(err.Error(), "panel.example") {
		t.Errorf("Fetch on an unparsable URL = %v; want no URL in it", err)
	}
}

func TestFetchRefusesARedirectToAnotherHost(t *testing.T) {
	// X-HWID is this machine's name: it goes to the panel and nowhere else.
	var leaked atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-HWID") != "" {
			leaked.Add(1)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer other.Close()
	panel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/sub", http.StatusFound)
	}))
	defer panel.Close()

	if _, err := Fetch(panel.URL+"/sub?token=S3CRET", "HWID-SECRET"); err == nil || strings.Contains(err.Error(), "S3CRET") || strings.Contains(err.Error(), "HWID-SECRET") {
		t.Fatalf("Fetch through a foreign redirect: err = %v; want a refusal without the token or the HWID", err)
	}
	if leaked.Load() != 0 {
		t.Errorf("X-HWID reached the other host %d times", leaked.Load())
	}
	// A redirect within the panel's host is still followed.
	var landed atomic.Int32
	same := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/final" {
			landed.Add(1)
			w.Write([]byte("list"))
			return
		}
		http.Redirect(w, r, "/final", http.StatusFound)
	}))
	defer same.Close()
	body, err := Fetch(same.URL+"/sub?token=S3CRET", "HWID")
	if err != nil || string(body) != "list" || landed.Load() != 1 {
		t.Errorf("Fetch within the host: body = %q, err = %v", body, err)
	}
}

func TestUpdateRestoresListWhenApplyFails(t *testing.T) {
	for name, tc := range map[string]struct {
		err  error
		want string
	}{
		"rejected":      {fmt.Errorf("%w: xray", slice.ErrRejected), "новый список серверов отвергнут, прежний список оставлен"},
		"not up":        {fmt.Errorf("%w: router did not come up", slice.ErrNotApplied), "роутер не поднялся на новом списке, прежний список оставлен"},
		"anything else": {errors.New("xray not found"), "новый список не применён, прежний список оставлен"},
	} {
		h := newHarness(t)
		before := h.setCurrent(t, subscriptionBody("a.example"), 8*24*time.Hour)
		h.body = "[" + entry("🇩🇪 Germany", vless("a.example", 8443, "grpc")) + "]"
		h.applyErr = tc.err

		_, errOut, err := h.run(t, false)
		if err == nil || !strings.Contains(errOut, tc.want) {
			t.Errorf("%s: err = %v, stderr = %q; want %q", name, err, errOut, tc.want)
		}
		if after, _ := os.ReadFile(h.paths.Servers); !bytes.Equal(before, after) {
			t.Errorf("%s: the new list stayed in place", name)
		}
		// The rotation window reads the age of the list: a rollback must not reset it.
		if info, err := os.Stat(h.paths.Servers); err != nil || time.Since(info.ModTime()) < 7*24*time.Hour {
			t.Errorf("%s: server.json is %v old after the rollback, want its original 8 days", name, info.ModTime())
		}
		if got := h.leftovers(t); !reflect.DeepEqual(got, []string{"server.json"}) {
			t.Errorf("%s: directory holds %v", name, got)
		}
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

func TestUpdateRotatesOversizedLogOnce(t *testing.T) {
	// A changed list rotates the log on its way through Apply: one restart,
	// not two. A list that stays rebuilds for the rotation alone, and a dry
	// run rebuilds for nothing.
	h := newHarness(t)
	t.Cleanup(config.Override("router.log_rotate_bytes = 10"))
	os.WriteFile(h.paths.Log, []byte("0123456789!"), 0o644)

	h.body = subscriptionBody("a.example")
	if _, _, err := h.run(t, false); err != nil || h.applied != 1 {
		t.Errorf("changed list: err = %v, applied %d; want nil and 1", err, h.applied)
	}
	h.body = subscriptionBody("a.example")
	if _, _, err := h.run(t, false); err != nil || h.applied != 2 {
		t.Errorf("unchanged list: err = %v, applied %d; want nil and 2 (one more for the rotation)", err, h.applied)
	}
	if _, _, err := h.run(t, true); err != nil || h.applied != 2 {
		t.Errorf("dry run: err = %v, applied %d; a rehearsal must not restart the router", err, h.applied)
	}
}

func TestUpdateResumesAnInterruptedReplace(t *testing.T) {
	// A backup left behind means the last run died between replacing the
	// list and applying it: the old list goes back before anything else, and
	// the fresh fetch brings the new one again.
	h := newHarness(t)
	h.body = "[" + entry("🇩🇪 Germany", vless("b.example", 8443, "grpc")) + "]"
	old := h.setCurrent(t, subscriptionBody("a.example"), 0)
	os.WriteFile(h.paths.ServersPrev, old, 0o600)
	WriteServers(h.paths.Servers, mustParse(t, h.body)) // what the dead run left in place

	out, errOut, err := h.run(t, false)
	if err != nil || h.applied != 1 {
		t.Fatalf("out = %q, err = %v, applied %d", out, err, h.applied)
	}
	if !strings.Contains(errOut, "прошлый запуск оборвался на замене списка, прежний список возвращён") {
		t.Errorf("stderr = %q", errOut)
	}
	if appdir.FileExists(h.paths.ServersPrev) {
		t.Error("the backup outlived the run")
	}
	if got := h.leftovers(t); !reflect.DeepEqual(got, []string{"server.json"}) {
		t.Errorf("directory holds %v", got)
	}
}

func TestUpdateDryRunHealsNothing(t *testing.T) {
	// The self-heal of an interrupted replace renames the live list: a
	// rehearsal only says so, and judges the fetched list against the
	// backup — the list the real run would restore.
	h := newHarness(t)
	h.body = "[" + entry("🇩🇪 Germany", vless("b.example", 8443, "grpc")) + "]"
	old := h.setCurrent(t, subscriptionBody("a.example"), 0)
	WriteServers(h.paths.Servers, mustParse(t, h.body)) // what the dead run left in place
	os.WriteFile(h.paths.ServersPrev, old, 0o600)
	left, _ := os.ReadFile(h.paths.Servers)

	out, errOut, err := h.run(t, true)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(errOut, "dry run: прошлый запуск оборвался на замене списка") {
		t.Errorf("stderr = %q", errOut)
	}
	if !strings.Contains(out, "dry run: список изменён") {
		t.Errorf("out = %q: the verdict must come from the backup, the list a real run restores", out)
	}
	if got, _ := os.ReadFile(h.paths.Servers); !bytes.Equal(got, left) || !appdir.FileExists(h.paths.ServersPrev) {
		t.Error("the rehearsal renamed the live list or consumed the backup")
	}
}

func TestFetchRefusesARedirectLoop(t *testing.T) {
	// Ten hops and enough: the refusal names the limit, not the host rule.
	var hops atomic.Int32
	loop := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hops.Add(1)
		http.Redirect(w, r, "/next", http.StatusFound)
	}))
	defer loop.Close()
	if _, err := Fetch(loop.URL+"/sub?token=S3CRET", "HWID"); err == nil || !strings.Contains(err.Error(), "слишком много редиректов") || strings.Contains(err.Error(), "S3CRET") {
		t.Errorf("err = %v; want the redirect limit named, without the token", err)
	}
	if hops.Load() != 10 {
		t.Errorf("hops = %d, want the client's limit of 10", hops.Load())
	}
}

func TestWriteServersRewritesACandidateWithFreshBits(t *testing.T) {
	// A candidate left by a dry run for inspection may have been chmodded
	// or edited: the next staging must not keep its wider mode.
	path := filepath.Join(t.TempDir(), "server.json.new")
	os.WriteFile(path, []byte("old"), 0o644)
	if err := WriteServers(path, mustParse(t, subscriptionBody("a.example"))); err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v, want 0600: the candidate carries credentials", info.Mode().Perm())
	}
	servers, err := outbound.Load(path)
	if err != nil || len(servers) != 1 {
		t.Errorf("reread = %v, %v", servers, err)
	}
}

// stubRouter makes the real slice.Apply runnable inside a test: a fake xray
// that accepts every config, a launchctl that reports a dead pid, and
// client ports nothing listens on. No live agent and no live port is touched.
func stubRouter(t *testing.T, paths *appdir.Paths) {
	t.Helper()
	dir := t.TempDir()
	xray := filepath.Join(dir, "xray")
	os.WriteFile(xray, []byte("#!/bin/sh\nexit 0\n"), 0o755)
	os.WriteFile(paths.Xray, []byte(xray+"\n"), 0o600)

	// A process that already exited: launchctl "starts" it, WaitUp sees it gone.
	dead := exec.Command("true")
	if err := dead.Run(); err != nil {
		t.Fatal(err)
	}
	launchctl := filepath.Join(dir, "launchctl")
	os.WriteFile(launchctl, []byte("#!/bin/sh\necho "+strconv.Itoa(dead.Process.Pid)+": $4\nexit 0\n"), 0o755)
	t.Setenv("PATH", dir)

	// Router ports nothing listens on: both inbounds.
	closedPort := freeLoopbackPort(t)
	t.Cleanup(config.Override(fmt.Sprintf("[ports]\nrouter_http = %d\nrouter_socks = %d", closedPort, closedPort)))
	os.WriteFile(paths.Hosts, []byte("typesafe.ai\n"), 0o644)
	os.WriteFile(paths.Observatory, []byte("https://observatory.example.com/generate_204\n"), 0o600)
}

func TestUpdateKeepsConfigAndListWhenTheRouterDoesNotComeUp(t *testing.T) {
	// Интеграция Update → настоящий slice.Apply: xray принимает конфиг, а
	// роутер на нём не поднимается. Должны вернуться и прежний конфиг, и
	// прежний список — раньше список откатывался, а новый конфиг оставался.
	h := newHarness(t)
	before := h.setCurrent(t, subscriptionBody("a.example"), 0)
	h.body = "[" + entry("🇩🇪 Germany", vless("a.example", 8443, "grpc")) + "]"
	oldConfig := []byte(`{"old": "config"}`)
	os.WriteFile(h.paths.Config, oldConfig, 0o600)
	stubRouter(t, h.paths)

	o := h.options(false)
	o.apply = nil // the real thing
	var stdout, stderr bytes.Buffer
	err := Update(h.paths, o, &stdout, &stderr)
	if err == nil || !errors.Is(err, slice.ErrNotApplied) {
		t.Fatalf("err = %v, want slice.ErrNotApplied", err)
	}
	if !strings.Contains(stderr.String(), "роутер не поднялся на новом списке, прежний список оставлен") {
		t.Errorf("stderr = %q", stderr.String())
	}
	if got, _ := os.ReadFile(h.paths.Config); !bytes.Equal(got, oldConfig) {
		t.Errorf("config.json = %s, want the previous config back", got)
	}
	if got, _ := os.ReadFile(h.paths.Servers); !bytes.Equal(got, before) {
		t.Error("server.json was not rolled back")
	}
	if appdir.FileExists(h.paths.ConfigPrev) || appdir.FileExists(h.paths.ServersPrev) || appdir.FileExists(h.paths.Candidate) {
		t.Error("transaction files left behind")
	}
}
