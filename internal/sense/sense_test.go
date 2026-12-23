package sense

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/config"
	"vpn-agent/internal/domainpin"
	"vpn-agent/internal/hosts"
	"vpn-agent/internal/outbound"
	"vpn-agent/internal/probe"
	"vpn-agent/internal/slice"
)

// fakeRouter is a stand-in for the xray http inbound: it answers any proxied
// request itself without dialing the target.
func fakeRouter(t *testing.T, status int32) string {
	t.Helper()
	var code atomic.Int32
	code.Store(status)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Host == "" {
			http.Error(w, "not a proxy request: "+r.URL.String(), http.StatusBadRequest)
			return
		}
		w.WriteHeader(int(code.Load()))
	}))
	t.Cleanup(proxy.Close)
	return proxy.URL
}

// deadProxy is a loopback proxy URL nothing listens on.
func deadProxy(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	url := "http://" + ln.Addr().String()
	ln.Close()
	return url
}

// seams are the effects of Run a test re-points. The zero value is a router
// that is up, with nothing behind either inbound, and an Apply and a sweep
// that must not be reached: a test that needs them says so. A proxy left
// empty is a closed loopback port, never the live one Run would pick.
type seams struct {
	proxy, liveProxy string
	apply            func(*appdir.Paths, io.Writer, io.Writer) error
	sweep            func(host, rawURL, current string) (string, error)
	capture          func() // counts the syncs of the pf anchor
	down             bool
	stale            bool // the live config is not what the files build
}

func (s seams) options(t *testing.T, dryRun bool) Options {
	t.Helper()
	o := Options{DryRun: dryRun}
	o.proxy, o.liveProxy = s.proxy, s.liveProxy
	if o.proxy == "" {
		o.proxy = deadProxy(t)
	}
	if o.liveProxy == "" {
		o.liveProxy = o.proxy
	}
	o.apply = s.apply
	if o.apply == nil {
		o.apply = func(*appdir.Paths, io.Writer, io.Writer) error {
			t.Error("Apply was reached without a stub: it would have touched the live directory")
			return errors.New("unexpected Apply")
		}
	}
	o.sweep = s.sweep
	if o.sweep == nil {
		o.sweep = func(string, string, string) (string, error) { return "", nil } // nobody answers; never a real xray
	}
	o.up = func() bool { return !s.down }
	o.outOfDate = func(*appdir.Paths) (bool, error) { return s.stale, nil }
	o.capture = func(*appdir.Paths, io.Writer) {
		if s.capture != nil {
			s.capture()
		}
	}
	o.findXray = func(*appdir.Paths) (string, error) { return "/fake/xray", nil }
	return o
}

// livePaths wires a throwaway live directory through the production path
// resolution: every file has its real name.
func livePaths(t *testing.T, hostsText, journalText string) *appdir.Paths {
	t.Helper()
	t.Setenv("VPN_SLICE_HOME", t.TempDir())
	paths, err := appdir.New()
	if err != nil {
		t.Fatal(err)
	}
	if hostsText != "" {
		if err := os.WriteFile(paths.Hosts, []byte(hostsText), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if journalText != "" {
		if err := os.WriteFile(paths.Log, []byte(journalText), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return paths
}

const (
	idEU = "11111111-1111-1111-1111-111111111111"
	idMD = "22222222-2222-2222-2222-222222222222"
)

const twoServers = `[{"tag":"sova-eu-28","protocol":"vless","settings":{"vnext":[{"address":"eu.example.com","port":443,"users":[{"id":"` + idEU + `"}]}]}},{"tag":"sova-md","protocol":"vless","settings":{"vnext":[{"address":"md.example.com","port":443,"users":[{"id":"` + idMD + `"}]}]}}]`

// pinnedHosts lists the domains the pin tests keep pinned: a pin of a domain
// that left the hosts list is an orphan and is dropped.
const pinnedHosts = manualHosts + "netflix.com\ncdn.example.com\nother.example.com\n"

func journal(host string, hits int) string {
	var b strings.Builder
	for i := range hits {
		fmt.Fprintf(&b, "2026/12/22 10:0%d:00 127.0.0.1:500%d accepted tcp:%s:443 [-> direct]\n", i%10, i%10, host)
	}
	return b.String()
}

// restrictedURL is a target the fake router answers itself while the direct
// request to it is refused: the classic «ограничен» verdict, no network.
const restrictedURL = "http://127.0.0.1:1/closed"

// useRestrictedURL re-points the probes at restrictedURL for the test.
func useRestrictedURL(t *testing.T) {
	t.Helper()
	old := probeURL
	probeURL = func(string) string { return restrictedURL }
	t.Cleanup(func() { probeURL = old })
}

// countApply returns an Apply stub that counts its calls and fails on demand.
func countApply(calls *int, fail bool) func(*appdir.Paths, io.Writer, io.Writer) error {
	return func(*appdir.Paths, io.Writer, io.Writer) error {
		*calls++
		if fail {
			return fmt.Errorf("xray rejected the config: %w", slice.ErrRejected)
		}
		return nil
	}
}

func run(t *testing.T, paths *appdir.Paths, s seams, dryRun bool) (out, errOut string, err error) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	err = Run(context.Background(), paths, s.options(t, dryRun), &stdout, &stderr)
	return stdout.String(), stderr.String(), err
}

func TestRunAppliesTheConfigTheFilesOutgrew(t *testing.T) {
	// A hosts section written for an Apply that never ran (the process died
	// between the two) must not wait for the next unrelated event: the config
	// is applied before the probes, which otherwise ride another config.
	useRestrictedURL(t)
	paths := livePaths(t, manualHosts, journal("target.example.com", 5))
	os.WriteFile(paths.Servers, []byte(twoServers), 0o600)
	var probes, applies, probesAtApply atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		probes.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer proxy.Close()
	apply := func(*appdir.Paths, io.Writer, io.Writer) error {
		probesAtApply.Store(probes.Load())
		applies.Add(1)
		return nil
	}
	seam := seams{proxy: proxy.URL, liveProxy: proxy.URL, apply: apply, stale: true}
	out, _, err := run(t, paths, seam, false)
	if err != nil {
		t.Fatal(err)
	}
	if applies.Load() != 1 || probesAtApply.Load() != 0 || probes.Load() == 0 {
		t.Errorf("applied %d times with %d probes before it and %d after; want the config applied before the first probe", applies.Load(), probesAtApply.Load(), probes.Load())
	}
	if !strings.Contains(out, "vpn-sense: config.json не соответствует hosts и закреплениям, применяю\n") {
		t.Errorf("stdout = %q", out)
	}
	// The router on the config the files build: the next tick applies nothing.
	seam.stale = false
	if out, _, err = run(t, paths, seam, false); err != nil || applies.Load() != 1 || strings.Contains(out, "применяю") {
		t.Errorf("applied %d times, err = %v, stdout = %q; want no second Apply", applies.Load(), err, out)
	}
	// --dry-run only reports.
	seam.stale = true
	if out, _, err = run(t, paths, seam, true); err != nil || applies.Load() != 1 || !strings.Contains(out, "vpn-sense: --dry-run: config.json не соответствует hosts и закреплениям, применил бы его\n") {
		t.Errorf("dry run applied %d times, err = %v, stdout = %q; want the report only", applies.Load(), err, out)
	}
	// A failed Apply is the tick's error: nothing is measured through a
	// router that runs another config.
	before := probes.Load()
	if _, _, err = run(t, paths, seams{proxy: proxy.URL, liveProxy: proxy.URL, apply: countApply(new(int), true), stale: true}, false); !errors.Is(err, slice.ErrRejected) || probes.Load() != before {
		t.Errorf("err = %v, probes %d -> %d; want the Apply error and no probe", err, before, probes.Load())
	}
}

func TestServed(t *testing.T) {
	// The VPN path answered: a website, or the host's own "nothing at the
	// root". A 403 is a block page as often as the host, and 5xx is trouble.
	for status, want := range map[int]bool{
		200: true, 204: true, 301: true, 399: true,
		400: true, 401: true, 404: true,
		403: false, 429: false, 500: false, 502: false,
	} {
		if got := served(status); got != want {
			t.Errorf("served(%d) = %v, want %v", status, got, want)
		}
		if reachable(status) != (status < 400) {
			t.Errorf("reachable(%d): the direct path keeps its own rule", status)
		}
	}
}

func TestRunFlipsAHostThatRefusesItsRoot(t *testing.T) {
	// A social network's static host answers 400 at "/" through the VPN while
	// its real assets are served; directly it is dead. That is a restricted
	// domain the VPN serves, not "no evidence": it flips like any other.
	paths := livePaths(t, manualHosts, journal("target.example.com", 5))
	os.WriteFile(paths.Servers, []byte(twoServers), 0o600)
	proxy := fakeRouter(t, http.StatusBadRequest)
	useRestrictedURL(t)

	var calls int
	out, _, err := run(t, paths, seams{proxy: proxy, apply: countApply(&calls, false)}, false)
	if err != nil || calls != 0 {
		t.Fatalf("err = %v, Apply вызван %d раз на первом тике; out: %s", err, calls, out)
	}
	if want := "vpn-sense: target.example.com: напрямую не отвечает (dial tcp 127.0.0.1:1: connect: connection refused), через VPN 400 — ограничен, тик 1/3\n"; !strings.Contains(out, want) {
		t.Errorf("stdout = %q, want it to carry %q", out, want)
	}
	for range 2 {
		if out, _, err = run(t, paths, seams{proxy: proxy, apply: countApply(&calls, false)}, false); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 1 || !strings.Contains(read(t, paths.Hosts), "target.example.com # с ") {
		t.Errorf("Apply вызван %d раз; hosts:\n%s", calls, read(t, paths.Hosts))
	}
}

func TestRunVerifiesAPinOnARefusedRoot(t *testing.T) {
	// A pinned CDN host keeps answering 400 at its root: that is the server
	// serving it, not the pin's server gone — no failure is counted.
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "no root", http.StatusBadRequest)
	}))
	defer origin.Close()
	old := probeURL
	probeURL = func(string) string { return origin.URL }
	t.Cleanup(func() { probeURL = old })

	paths := livePaths(t, pinnedHosts, "")
	os.WriteFile(paths.Servers, []byte(twoServers), 0o600)
	proxy := fakeRouter(t, http.StatusBadRequest)
	before := `{"domains":{"netflix.com":{"tag":"sova-nl","since":"2026-12-21T00:00:00Z","checked":"2026-12-21T00:00:00Z"}}}`
	os.WriteFile(paths.DomainPins, []byte(before), 0o600)

	out, _, err := run(t, paths, seams{proxy: proxy, liveProxy: proxy, apply: countApply(new(int), false)}, false)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "не ответил") {
		t.Errorf("a refused root read as a dead pin: %s", out)
	}
	after, _ := domainpin.Load(paths.DomainPins)
	if e := after.Domains["netflix.com"]; e == nil || e.Checked == "2026-12-21T00:00:00Z" || e.Fails != 0 {
		t.Errorf("the pin was not verified on a 400 root: %+v", e)
	}
}

func TestRunFlipsAfterThreeTicks(t *testing.T) {
	// direct к restrictedURL отказан, роутер-заглушка отвечает 200: классическое
	// «ограничен» без реальной сети.
	paths := livePaths(t, manualHosts, journal("target.example.com", 5))
	os.WriteFile(paths.Servers, []byte(twoServers), 0o600)
	proxy := fakeRouter(t, http.StatusOK)
	useRestrictedURL(t)

	var calls int
	var out string
	for range 3 {
		var err error
		out, _, err = run(t, paths, seams{proxy: proxy, apply: countApply(&calls, false)}, false)
		if err != nil {
			t.Fatal(err)
		}
		if calls > 1 {
			t.Fatalf("Apply должен вызваться только после третьего тика, вызван %d", calls)
		}
	}
	if calls != 1 {
		t.Fatalf("Apply вызван %d раз, хочется ровно 1, последний вывод: %s", calls, out)
	}
	hostsText := read(t, paths.Hosts)
	if !strings.Contains(hostsText, hosts.Marker()) || !strings.Contains(hostsText, "target.example.com # с ") {
		t.Errorf("hosts без новой записи:\n%s", hostsText)
	}
	st, err := Load(paths.Sense)
	if err != nil {
		t.Fatal(err)
	}
	if e := st.Domains["target.example.com"]; e == nil || !e.Flipped || e.Ticks != 0 {
		t.Fatalf("state после flip: %+v", e)
	}

	// Перевёрнутый домен — больше не кандидат: Apply не дёргается.
	if out, _, err = run(t, paths, seams{proxy: proxy, apply: countApply(&calls, false)}, false); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Errorf("перевёрнутый домен снова дошёл до Apply (%d вызовов)", calls)
	}
	if !strings.Contains(out, "кандидатов нет") {
		t.Errorf("хочется «кандидатов нет», печаталось: %s", out)
	}
}

func TestRunRollbackOnRejectedConfig(t *testing.T) {
	paths := livePaths(t, manualHosts, journal("target.example.com", 5))
	os.WriteFile(paths.Servers, []byte(twoServers), 0o600)
	proxy := fakeRouter(t, http.StatusOK)
	useRestrictedURL(t)
	before := read(t, paths.Hosts)

	var calls int
	var err error
	for range 3 {
		_, _, err = run(t, paths, seams{proxy: proxy, apply: countApply(&calls, true)}, false)
	}
	if err == nil {
		t.Fatal("отклонённый конфиг должен быть ошибкой")
	}
	if !strings.Contains(err.Error(), "конфиг не принят, hosts откачен") {
		t.Errorf("err = %v", err)
	}
	// hosts откачен к ручной части, state помнит тики и снова готов
	// перевернуть на следующем ограниченном тике.
	if got := read(t, paths.Hosts); got != before {
		t.Errorf("hosts не откачен:\n%s", got)
	}
	if _, err := os.Stat(paths.Hosts + config.Get().Files.BackupSuffix); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("копия hosts пережила откат: %v", err)
	}
	st, err := Load(paths.Sense)
	if err != nil {
		t.Fatal(err)
	}
	// Прогон с отклонённым конфигом возвращается до Save: на диске остаются
	// тики двух прошлых прогонов, следующий ограниченный тик снова даст flip.
	if e := st.Domains["target.example.com"]; e == nil || e.Flipped || e.Ticks != config.Get().Sense.RestrictedTicks-1 {
		t.Errorf("state после отката: %+v", e)
	}
}

func TestRunRollbackNamesARouterThatDidNotStart(t *testing.T) {
	paths := livePaths(t, manualHosts, journal("target.example.com", 5))
	os.WriteFile(paths.Servers, []byte(twoServers), 0o600)
	proxy := fakeRouter(t, http.StatusOK)
	useRestrictedURL(t)
	st := empty()
	st.entry("target.example.com").Ticks = config.Get().Sense.RestrictedTicks
	if err := st.Save(paths.Sense); err != nil {
		t.Fatal(err)
	}
	before := read(t, paths.Hosts)
	apply := func(*appdir.Paths, io.Writer, io.Writer) error {
		return fmt.Errorf("%w: router did not come up", slice.ErrNotApplied)
	}
	_, _, err := run(t, paths, seams{proxy: proxy, apply: apply}, false)
	if err == nil || !strings.Contains(err.Error(), "роутер не поднялся на новом конфиге, hosts откачен") {
		t.Fatalf("err = %v", err)
	}
	if read(t, paths.Hosts) != before {
		t.Error("hosts не откачен")
	}
}

func TestRunDryRunWritesNothing(t *testing.T) {
	paths := livePaths(t, manualHosts, journal("target.example.com", 5))
	os.WriteFile(paths.Servers, []byte(twoServers), 0o600)
	os.WriteFile(paths.Pin, []byte(`{"tag":"sova-eu-28","history":{}}`), 0o600)
	proxy := fakeRouter(t, http.StatusOK)
	useRestrictedURL(t)

	// --dry-run не копит тики между прогонами: сеем два, один прогон — третий.
	st := empty()
	st.entry("target.example.com").Ticks = 2
	if err := st.Save(paths.Sense); err != nil {
		t.Fatal(err)
	}

	var calls int
	out, _, err := run(t, paths, seams{proxy: proxy, apply: countApply(&calls, false)}, true)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 0 {
		t.Errorf("--dry-run дошёл до Apply (%d вызовов)", calls)
	}
	// state остался как был: dry-run не пишет ни засеянные тики, ни flip.
	st, err = Load(paths.Sense)
	if err != nil {
		t.Fatal(err)
	}
	if e := st.Domains["target.example.com"]; e == nil || e.Ticks != 2 || e.Flipped {
		t.Errorf("--dry-run изменил state: %+v", e)
	}
	if got := read(t, paths.Hosts); strings.Contains(got, hosts.Marker()) {
		t.Errorf("--dry-run изменил hosts:\n%s", got)
	}
	if !strings.Contains(out, "записал бы target.example.com в hosts") || !strings.Contains(out, "закрепил бы target.example.com за sova-eu-28") {
		t.Errorf("--dry-run не отчитался о будущем flip: %s", out)
	}
}

func TestRunRestoresTheCapture(t *testing.T) {
	// pf забывает правила на перезагрузке: такт возвращает их до проб, dry
	// run ничего не трогает, без роутера трогать нечего.
	captures := 0
	s := seams{proxy: deadProxy(t), capture: func() { captures++ }}
	paths := livePaths(t, manualHosts, "")
	os.WriteFile(paths.Servers, []byte(twoServers), 0o600)
	if _, _, err := run(t, paths, s, true); err != nil {
		t.Fatal(err)
	}
	if captures != 0 {
		t.Errorf("a dry run synced the capture %d times, want 0", captures)
	}
	if _, _, err := run(t, paths, s, false); err != nil {
		t.Fatal(err)
	}
	if captures != 1 {
		t.Errorf("a tick synced the capture %d times, want 1", captures)
	}
	s.down = true
	if _, _, err := run(t, paths, s, false); err != nil {
		t.Fatal(err)
	}
	if captures != 1 {
		t.Errorf("without the router the capture was synced %d times, want 1", captures)
	}
}

func TestRunSkipsTheTickWhenTheRouterIsDown(t *testing.T) {
	// Без роутера нет контрольной группы: прямой отказ читался бы как
	// ограничение, а закрепление могло уехать на случайный сервер перебора.
	paths := livePaths(t, manualHosts, journal("target.example.com", 5))
	os.WriteFile(paths.Servers, []byte(twoServers), 0o600)
	out, _, err := run(t, paths, seams{proxy: deadProxy(t), down: true}, false)
	if err != nil || out != "vpn-sense: роутер не запущен, такт пропущен\n" {
		t.Fatalf("out = %q, err = %v", out, err)
	}
	if _, err := os.Stat(paths.Sense); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("тихий тик записал state: %v", err)
	}
}

func TestRunSilentRouterSkipsDomain(t *testing.T) {
	paths := livePaths(t, manualHosts, journal("target.example.com", 5))
	os.WriteFile(paths.Servers, []byte(twoServers), 0o600)
	proxy := fakeRouter(t, http.StatusBadGateway)
	dead := deadProxy(t)
	old := probeURL
	probeURL = func(string) string { return dead }
	t.Cleanup(func() { probeURL = old })

	out, _, err := run(t, paths, seams{proxy: proxy}, false)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "ограничен") {
		t.Errorf("без ответа роутера вердикта быть не должно: %s", out)
	}
	st, err := Load(paths.Sense)
	if err != nil {
		t.Fatal(err)
	}
	if e := st.Domains["target.example.com"]; e == nil || e.Verdict != verdictSilent || e.Ticks != 0 {
		t.Errorf("тихий тик не должен копить счётчик: %+v", e)
	}
}

func TestRunRetriesADirectErrorOnce(t *testing.T) {
	// M-7: a transport error on the direct path gets the same single repeat
	// the router path gets — one transient drop is no restriction.
	var direct atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if direct.Add(1) == 1 {
			panic(http.ErrAbortHandler)
		}
		fmt.Fprintln(w, "hello")
	}))
	defer origin.Close()
	old := probeURL
	probeURL = func(string) string { return origin.URL }
	t.Cleanup(func() { probeURL = old })
	paths := livePaths(t, manualHosts, journal("ok.example.com", 5))
	os.WriteFile(paths.Servers, []byte(twoServers), 0o600)
	proxy := fakeRouter(t, http.StatusOK)

	if out, _, err := run(t, paths, seams{proxy: proxy}, false); err != nil || strings.Contains(out, "ограничен") {
		t.Fatalf("out = %s, err = %v; живой direct после повтора не ограничение", out, err)
	}
	if direct.Load() < 2 {
		t.Errorf("прямая ошибка не повторена: запросов %d", direct.Load())
	}
}

func TestRunDirectOKResetsTicks(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "hello")
	}))
	defer origin.Close()
	old := probeURL
	probeURL = func(string) string { return origin.URL }
	t.Cleanup(func() { probeURL = old })

	paths := livePaths(t, manualHosts, journal("ok.example.com", 4))
	os.WriteFile(paths.Servers, []byte(twoServers), 0o600)
	proxy := fakeRouter(t, http.StatusOK)

	st := empty()
	st.entry("ok.example.com").Ticks = 2 // две прошлые неудачи direct
	if err := st.Save(paths.Sense); err != nil {
		t.Fatal(err)
	}

	out, _, err := run(t, paths, seams{proxy: proxy}, false)
	if err != nil {
		t.Fatal(err)
	}
	st, err = Load(paths.Sense)
	if err != nil {
		t.Fatal(err)
	}
	if e := st.Domains["ok.example.com"]; e == nil || e.Ticks != 0 || e.Verdict != verdictOK {
		t.Errorf("direct ответил, счётчик должен сброситься: %+v", e)
	}
	if strings.Contains(out, "ограничен") {
		t.Errorf("живой direct не должен считаться ограничением: %s", out)
	}
}

func TestRunSecondFlipKeepsEarlierDomains(t *testing.T) {
	// Регрессия P0: fresh считается против ручной части, а не против всего
	// файла — иначе второй флип вытирает первый домен из секции.
	paths := livePaths(t, manualHosts, journal("b.example.com", 5))
	os.WriteFile(paths.Servers, []byte(twoServers), 0o600)
	proxy := fakeRouter(t, http.StatusOK)
	useRestrictedURL(t)

	st := empty()
	ae := st.entry("a.example.com")
	ae.Flipped, ae.Since = true, "2026-12-20T00:00:00Z"
	if err := st.Save(paths.Sense); err != nil {
		t.Fatal(err)
	}
	section := manualHosts + hosts.Marker() + "\n" + config.Get().Hosts.Note + "\n" + config.Get().Hosts.Recipe + "\na.example.com # с 2026-12-20\n"
	if err := os.WriteFile(paths.Hosts, []byte(section), 0o644); err != nil {
		t.Fatal(err)
	}

	var calls int
	for range 3 {
		if _, _, err := run(t, paths, seams{proxy: proxy, apply: countApply(&calls, false)}, false); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 1 {
		t.Fatalf("Apply вызван %d раз, хочется 1", calls)
	}
	hostsText := read(t, paths.Hosts)
	if !strings.Contains(hostsText, "a.example.com # с 2026-12-20") {
		t.Errorf("первый флип вытерт из секции:\n%s", hostsText)
	}
	if !strings.Contains(hostsText, "b.example.com # с ") {
		t.Errorf("второй домен не добавлен:\n%s", hostsText)
	}
}

func TestRunAdoptsTheSectionWhenTheStateIsLost(t *testing.T) {
	// A lost sense-state.json used to wipe every earlier line of the section
	// at the next flip, without a word: the section is adopted instead.
	paths := livePaths(t, manualHosts+hosts.Marker()+"\n"+config.Get().Hosts.Note+"\n"+config.Get().Hosts.Recipe+"\na.example.com # с 2026-12-20\n", journal("b.example.com", 5))
	os.WriteFile(paths.Servers, []byte(twoServers), 0o600)
	proxy := fakeRouter(t, http.StatusOK)
	useRestrictedURL(t)

	var calls int
	for i := range 3 {
		out, _, err := run(t, paths, seams{proxy: proxy, apply: countApply(&calls, false)}, false)
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 && !strings.Contains(out, "усыновляю: a.example.com") {
			t.Errorf("нет сообщения об усыновлении: %s", out)
		}
		if i > 0 && strings.Contains(out, "усыновляю") {
			t.Errorf("усыновление повторяется на каждом тике: %s", out)
		}
	}
	hostsText := read(t, paths.Hosts)
	if !strings.Contains(hostsText, "a.example.com # с 2026-12-20") || !strings.Contains(hostsText, "b.example.com # с ") {
		t.Errorf("усановленный домен потерян:\n%s", hostsText)
	}
	st, _ := Load(paths.Sense)
	if e := st.Domains["a.example.com"]; e == nil || !e.Flipped || e.Since != sectionSince("2026-12-20") {
		t.Errorf("усановленная запись: %+v", e)
	}
}

func TestRunReleasesADomainExcludedInWatch(t *testing.T) {
	// "-host" in watch is the way back to the direct access: out of the
	// section and out of the pins, in one tick, and never a candidate again.
	paths := livePaths(t, manualHosts, journal("target.example.com", 5))
	os.WriteFile(paths.Servers, []byte(twoServers), 0o600)
	os.WriteFile(paths.Pin, []byte(`{"tag":"sova-eu-28","history":{}}`), 0o600)
	os.WriteFile(paths.DomainPins, []byte(`{"domains":{"target.example.com":{"tag":"sova-eu-28","since":"2026-12-21T00:00:00Z","checked":"2026-12-21T00:00:00Z"}}}`), 0o600)
	os.WriteFile(paths.Watch, []byte("# никогда через VPN\n-target.example.com\n"), 0o600)
	proxy := fakeRouter(t, http.StatusOK)
	useRestrictedURL(t)

	st := empty()
	e := st.entry("target.example.com")
	e.Flipped, e.Since = true, "2026-12-20T00:00:00Z"
	if err := st.Save(paths.Sense); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.Hosts, []byte(manualHosts+hosts.Marker()+"\n"+config.Get().Hosts.Note+"\n"+config.Get().Hosts.Recipe+"\ntarget.example.com # с 2026-12-20\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var calls int
	out, _, err := run(t, paths, seams{proxy: proxy, liveProxy: proxy, apply: countApply(&calls, false)}, false)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("Apply вызван %d раз, хочется 1: секция изменилась", calls)
	}
	if got := read(t, paths.Hosts); got != manualHosts {
		t.Errorf("домен не вернулся на прямой доступ:\n%s", got)
	}
	pins, _ := domainpin.Load(paths.DomainPins)
	if len(pins.Domains) != 0 {
		t.Errorf("закрепление не удалено: %+v", pins.Domains)
	}
	if !strings.Contains(out, "исключён в watch, возвращаю на прямой доступ") || !strings.Contains(out, "закрепление удалено") {
		t.Errorf("нет сообщения о возврате: %s", out)
	}
	// The journal still knows the domain: it must not come back.
	out, _, err = run(t, paths, seams{proxy: proxy, apply: countApply(&calls, false)}, false)
	if err != nil || strings.Contains(out, "ограничен") {
		t.Errorf("исключённый домен снова кандидат: %s (%v)", out, err)
	}
}

func TestWatchCappedAndDeduped(t *testing.T) {
	// Вариант в другом регистре — первым: за лимитом он уже не рассматривается.
	watch := []candidate{{host: "WWW.EXAMPLE.com.", hits: watchHits}}
	for i := range 15 {
		watch = append(watch, candidate{host: fmt.Sprintf("d%d.example.com", i), hits: watchHits})
	}
	journal := map[string]int{"www.example.com": 9}

	got := candidates(nil, nil, watch, journal, empty(), 3, time.Now())
	if len(got) != 3 {
		t.Fatalf("кандидатов %d, бюджет пробы 3", len(got))
	}
	if got[0].host != "www.example.com" {
		t.Errorf("watch-вариант не сведён с журнальным: %s", got[0].host)
	}
	for _, c := range got[1:] {
		if c.host == "www.example.com" {
			t.Error("журнальный дубликат не отфильтрован")
		}
	}
}

func TestCandidatesRejectsInvalidDomains(t *testing.T) {
	journal := map[string]int{"bad!host": 9, "ok.example.com": 3, "foo.localhost": 9, "myapp.test": 9, "host.localdomain": 9, "a.onion": 9, "x.example.com": 9, "never.example.com": 9, "sub.never.example.com": 9, "swept.example.com": 9}
	st := empty()
	now := time.Now()
	st.entry("swept.example.com").Shopped = now.Add(-time.Minute).UTC().Format(time.RFC3339)
	got := candidates(nil, []string{"never.example.com"}, nil, journal, st, 10, now)
	if len(got) != 2 || got[0].host != "x.example.com" || got[1].host != "ok.example.com" {
		t.Errorf("мусорный, локальный, исключённый и недавно перебранный хосты должны отсеиваться на входе: %+v", got)
	}
}

func TestCandidatesDropSubdomainsOfFlipped(t *testing.T) {
	// Регрессия: после флипа instagram.com журнал продолжал предлагать
	// www.instagram.com — секция разрасталась дублями www.*.
	st := empty()
	fe := st.entry("instagram.com")
	fe.Flipped, fe.Since = true, "2026-12-22T00:00:00Z"

	got := candidates(nil, nil, nil, map[string]int{"www.instagram.com": 9}, st, 10, time.Now())
	if len(got) != 0 {
		t.Errorf("поддомен перевернутого домена не должен быть кандидатом: %+v", got)
	}
}

func TestProbeRetriesOnceOnTransportError(t *testing.T) {
	// Netflix-подобные шилды роняют часть рукопожатий с датацентровых IP:
	// первый обрыв не должен превращать тик в тихий, если повтор отвечает.
	var n atomic.Int32
	flaky := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n.Add(1)%2 == 1 {
			panic(http.ErrAbortHandler) // транспортная ошибка у клиента
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer flaky.Close()

	cands := []candidate{{host: "cdn.example.com", url: "http://127.0.0.1:1/closed", hits: watchHits}}
	st := empty()
	tk := newTestTick(t, seams{proxy: flaky.URL})
	var out bytes.Buffer
	tk.stdout, tk.stderr = &out, &out
	tk.probeAll(st, cands)
	if n.Load() < 2 {
		t.Fatalf("повторной VPN-пробы не было, запросов: %d", n.Load())
	}
	e := st.Domains["cdn.example.com"]
	if e == nil || e.Verdict != verdictRestricted || e.Ticks != 1 {
		t.Errorf("обрыв должен был повториться и дать ограниченный тик: %+v", e)
	}
	if !strings.Contains(out.String(), "ограничен") {
		t.Errorf("вердикт не в выводе: %s", out.String())
	}
}

// newTestTick is one tick's plumbing around the seams, for the steps that
// are tested on their own.
func newTestTick(t *testing.T, s seams) *tick {
	t.Helper()
	paths := livePaths(t, pinnedHosts, "")
	os.WriteFile(paths.Servers, []byte(twoServers), 0o600)
	o := s.options(t, false)
	tk := &tick{ctx: context.Background(), paths: paths, o: o, observer: probe.TCPObserver{}, now: time.Now(), stdout: io.Discard, stderr: io.Discard, servers: mustServers(t, twoServers), manual: []string{"typesafe.ai", "youtube.com"}}
	tk.sw = &sweeper{tick: tk, left: config.Get().Sense.ShopBudget}
	return tk
}

func mustServers(t *testing.T, list string) []outbound.Server {
	t.Helper()
	var servers []outbound.Server
	dec := json.NewDecoder(strings.NewReader(list))
	dec.UseNumber()
	if err := dec.Decode(&servers); err != nil {
		t.Fatal(err)
	}
	return servers
}

func TestSilentHostsYieldProbeBudget(t *testing.T) {
	// Регрессия: тихий вердикт (нет ответа по обеим пробам) не имел
	// кулдауна — телеметрия и API-гейты с корнем 400/404 занимали все слоты
	// каждый прогон и голодали новые домены из журнала.
	now := time.Now()
	st := empty()
	q := st.entry("quiet.example.com")
	q.Verdict, q.Last = verdictSilent, now.Add(-time.Minute).UTC().Format(time.RFC3339)

	// Тихий на кулдауне — не кандидат.
	journal := map[string]int{"quiet.example.com": 99, "fresh.example.com": 3}
	got := candidates(nil, nil, nil, journal, st, 10, now)
	if len(got) != 1 || got[0].host != "fresh.example.com" {
		t.Errorf("тихий домен должен уступать слот: %+v", got)
	}

	// Кулдаун вышел — возвращается.
	got = candidates(nil, nil, nil, journal, st, 10, now.Add(7*time.Hour))
	var found bool
	for _, c := range got {
		if c.host == "quiet.example.com" {
			found = true
		}
	}
	if !found {
		t.Errorf("после кулдауна тихий домен снова кандидат: %+v", got)
	}

	// Таймаут — другой вердикт и другой, короткий кулдаун: обрывы шилдов
	// проходя́т на следующей попытке, флип не должен ждать полдня.
	tm := st.entry("flaky.example.com")
	tm.Verdict, tm.Last = verdictTimeout, now.Add(-time.Minute).UTC().Format(time.RFC3339)
	journal["flaky.example.com"] = 5
	got = candidates(nil, nil, nil, journal, st, 10, now)
	for _, c := range got {
		if c.host == "flaky.example.com" {
			t.Error("таймаут на кулдауне не должен быть кандидатом")
		}
	}
	got = candidates(nil, nil, nil, journal, st, 10, now.Add(31*time.Minute))
	found = false
	for _, c := range got {
		if c.host == "flaky.example.com" {
			found = true
		}
	}
	if !found {
		t.Errorf("через полчаса таймаут снова кандидат: %+v", got)
	}
	// Ограниченная серия, ставшая тихой, тоже уступает слот: раньше она
	// держала пробу каждый тик и первой съедала перебор.
	stalled := st.entry("stalled.example.com")
	stalled.Ticks, stalled.Verdict = 2, verdictSilent
	stalled.Last = now.Add(-time.Minute).UTC().Format(time.RFC3339)
	journal["stalled.example.com"] = 9
	got = candidates(nil, nil, nil, journal, st, 10, now)
	for _, c := range got {
		if c.host == "stalled.example.com" {
			t.Error("зависшая серия не должна занимать слот каждый тик")
		}
	}
}

func TestReadWatchURLs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "watch")
	os.WriteFile(path, []byte(strings.Join([]string{
		"# коммент",
		"https://dl.stencil.so/path/artifact.bin",
		"plain.example.com",
		"ftp://nope.example/f",             // не http(s)
		"https://bad!host.example/f",       // не домен
		"https://1.2.3.4/f",                // IP-хост
		"https://user:secret@x.example/f",  // учётные данные
		"ftp://user:secret2@ftp.example/f", // не http(s) и учётные данные
		"user:secret3@bare.example",        // учётные данные без схемы
		"-excluded.example.com",
		"-bad!host",
	}, "\n")), 0o600)
	watch, never, skipped, err := readWatch(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(watch) != 2 {
		t.Fatalf("watch: %+v, хочется 2 кандидата", watch)
	}
	urlC := watch[0].host == "dl.stencil.so" && watch[0].url == "https://dl.stencil.so/path/artifact.bin"
	if !urlC || watch[1].host != "plain.example.com" || watch[1].url != "" {
		t.Errorf("кандидаты watch: %+v", watch)
	}
	if len(never) != 1 || never[0] != "excluded.example.com" {
		t.Errorf("исключения: %v", never)
	}
	if len(skipped) != 7 {
		t.Errorf("пропущено %d, хочется 7: %v", len(skipped), skipped)
	}
	// Every entry with credentials is skipped with them hidden, whatever its
	// scheme: the skipped list is printed to sense.log as it is.
	joined := strings.Join(skipped, "\n")
	if strings.Contains(joined, "secret") || !strings.Contains(joined, "…@x.example/f (учётные данные в записи)") || !strings.Contains(joined, "…@bare.example (учётные данные в записи)") {
		t.Errorf("пароль из watch попал в сообщение: %q", joined)
	}
}

func TestProbeAllUsesExactWatchURL(t *testing.T) {
	// URL из watch пробуется как есть: корень CDN может 403-ить оба пути,
	// а ограничение сидит в конкретном пути артефакта.
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/artifact.bin" {
			http.Error(w, "not the artifact", http.StatusForbidden)
			return
		}
		fmt.Fprintln(w, "binary")
	}))
	defer origin.Close()
	proxy := fakeRouter(t, http.StatusOK)
	cands := []candidate{{host: "cdn.example.com", url: origin.URL + "/artifact.bin", hits: watchHits}}

	// Прошлые ограниченные тики по этому URL; живой direct сбрасывает счётчик.
	st := empty()
	st.entry("cdn.example.com").Ticks = 2
	var out bytes.Buffer
	tk := newTestTick(t, seams{proxy: proxy})
	tk.stdout, tk.stderr = &out, &out
	flips := tk.probeAll(st, cands)
	if len(flips) != 0 {
		t.Errorf("живой direct по URL не должен давать флип: %+v", flips)
	}
	if e := st.Domains["cdn.example.com"]; e.Ticks != 0 || e.Verdict != verdictOK {
		t.Errorf("точный URL должен был ответить: %+v", e)
	}
	if strings.Contains(out.String(), "ограничен") {
		t.Errorf("живой direct по URL не должен считаться ограничением: %s", out.String())
	}

	// Оба пути 403 — тихий тик, счётчик не растёт: VPN-сторона отвечает 403.
	blockedProxy := fakeRouter(t, http.StatusForbidden)
	blocked := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusForbidden)
	}))
	defer blocked.Close()
	st2 := empty()
	st2.entry("cdn.example.com").Ticks = 1
	cands2 := []candidate{{host: "cdn.example.com", url: blocked.URL + "/artifact.bin", hits: watchHits}}
	tk = newTestTick(t, seams{proxy: blockedProxy})
	out.Reset()
	tk.probeAll(st2, cands2)
	if e := st2.Domains["cdn.example.com"]; e.Ticks != 1 || e.Verdict != verdictSilent {
		t.Errorf("403 на обоих путях — нет вывода, а не тик: %+v", e)
	}
}

func TestReadWatch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "watch")
	os.WriteFile(path, []byte("# коммент\nOK.Example.com\n1.2.3.4\nbad entry!\n*.sub.example.com\n"), 0o600)
	watch, never, skipped, err := readWatch(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(watch) != 2 || watch[0].host != "ok.example.com" || watch[1].host != "sub.example.com" {
		t.Errorf("watch: %+v", watch)
	}
	if watch[0].url != "" || watch[1].url != "" || watch[0].hits != watchHits {
		t.Errorf("домены без URL: %+v", watch)
	}
	if len(never) != 0 || len(skipped) != 2 {
		t.Errorf("исключения %v, пропущено %d, хочется 2: %v", never, len(skipped), skipped)
	}
	// Отсутствующий файл — не ошибка: watch необязателен.
	watch, never, skipped, err = readWatch(filepath.Join(t.TempDir(), "absent"))
	if err != nil || watch != nil || never != nil || skipped != nil {
		t.Errorf("нет файла: %v %v %v %v", watch, never, skipped, err)
	}
}

func TestRunMissingHostsIsError(t *testing.T) {
	paths := livePaths(t, "", "")
	os.WriteFile(paths.Servers, []byte(twoServers), 0o600)
	if _, _, err := run(t, paths, seams{proxy: deadProxy(t)}, false); err == nil || !strings.Contains(err.Error(), "cannot read") {
		t.Errorf("нет hosts — Run должен вернуть ошибку: %v", err)
	}
}

func TestRunReportsAnUnreadableServerList(t *testing.T) {
	// The list decides the global target: without it the tick is wrong, not
	// merely poorer, and the error must surface.
	paths := livePaths(t, manualHosts, journal("target.example.com", 5))
	os.WriteFile(paths.Servers, []byte("{oops"), 0o600)
	if _, _, err := run(t, paths, seams{proxy: deadProxy(t)}, false); err == nil {
		t.Error("битый server.json должен быть ошибкой тика")
	}
}

func TestRunSkipsBadHostsLines(t *testing.T) {
	// Одна опечатка в hosts не должна останавливать пробник.
	paths := livePaths(t, manualHosts+"https://typo.example.com\n", journal("target.example.com", 5))
	os.WriteFile(paths.Servers, []byte(twoServers), 0o600)
	proxy := fakeRouter(t, http.StatusBadGateway)
	_, errOut, err := run(t, paths, seams{proxy: proxy}, false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(errOut, "bad IP entry: https://typo.example.com") || !strings.Contains(errOut, "запись пропущена") {
		t.Errorf("stderr = %q", errOut)
	}
}

func TestRunFlipsThrottledDomain(t *testing.T) {
	// linear.app класс: direct отвечает 200, но тело встаёт после 16 КБ,
	// через VPN летает. Пробник меряет байты, а не только коды.
	block := make(chan struct{})
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(make([]byte, 16*1024))
		w.(http.Flusher).Flush()
		<-block
	}))
	t.Cleanup(func() { close(block); origin.Close() })
	old := probeURL
	probeURL = func(string) string { return origin.URL }
	t.Cleanup(func() { probeURL = old })
	t.Cleanup(config.Override("[sense]\nprobe_timeout = \"300ms\"\n"))

	paths := livePaths(t, manualHosts, journal("linear.app", 5))
	os.WriteFile(paths.Servers, []byte(twoServers), 0o600)
	proxy := fakeRouter(t, http.StatusOK)

	// Два прошлых ограниченных тика — этот добивает.
	st := empty()
	st.entry("linear.app").Ticks = 2
	if err := st.Save(paths.Sense); err != nil {
		t.Fatal(err)
	}

	var calls int
	out, _, err := run(t, paths, seams{proxy: proxy, apply: countApply(&calls, false)}, false)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("Apply вызван %d раз: %s", calls, out)
	}
	if got := read(t, paths.Hosts); !strings.Contains(got, "linear.app # с ") {
		t.Errorf("hosts без новой записи:\n%s", got)
	}
	if !strings.Contains(out, "передача встала") || !strings.Contains(out, "ограничен") {
		t.Errorf("нет вердикта о душёной передаче: %s", out)
	}
}

func TestRunPinsFreshFlipsToGlobalTarget(t *testing.T) {
	// Sticky exits: флип закрепляет домен за глобальным таргетом — тем
	// сервером, что только что ответил пробе. Один сайт — один адрес.
	paths := livePaths(t, manualHosts, journal("target.example.com", 5))
	os.WriteFile(paths.Servers, []byte(twoServers), 0o600)
	os.WriteFile(paths.Pin, []byte(`{"tag":"sova-eu-28","history":{}}`), 0o600)
	proxy := fakeRouter(t, http.StatusOK)
	useRestrictedURL(t)

	// Два прошлых ограниченных тика — этот добивает и закрепляет.
	st := empty()
	st.entry("target.example.com").Ticks = 2
	if err := st.Save(paths.Sense); err != nil {
		t.Fatal(err)
	}

	var calls int
	if _, _, err := run(t, paths, seams{proxy: proxy, apply: countApply(&calls, false)}, false); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("Apply вызван %d раз", calls)
	}
	pins, _ := domainpin.Load(paths.DomainPins)
	e := pins.Domains["target.example.com"]
	if e == nil || e.Tag != "sova-eu-28" || e.URL != "" || e.Identity == "" {
		t.Errorf("флип не закрепился за глобальный таргет: %+v", e)
	}
	if info, err := os.Stat(paths.DomainPins); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("права domain-pins.json = %v, хочется 0600", info.Mode().Perm())
	}
}

func TestProbeAllCarriesTheWatchURL(t *testing.T) {
	// A flip measured on a watch URL keeps that URL, so the pin repeats the
	// same request later: the https root of a CDN answers 403 on every path
	// while the artifact path is the one that matters.
	artifact := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "root is forbidden", http.StatusForbidden)
	}))
	defer artifact.Close()
	watchURL := artifact.URL + "/artifact.bin"
	proxy := fakeRouter(t, http.StatusOK) // through the router everything answers
	st := empty()
	st.entry("cdn.example.com").Ticks = config.Get().Sense.RestrictedTicks - 1
	tk := newTestTick(t, seams{proxy: proxy})
	flips := tk.probeAll(st, []candidate{{host: "cdn.example.com", url: watchURL, hits: watchHits}})
	if len(flips) != 1 || flips[0].url != watchURL || flips[0].tag != "" {
		t.Fatalf("flips = %+v, хочется один флип с URL %q", flips, watchURL)
	}
	// A bare-domain candidate carries no URL: the pin falls back to the root.
	st = empty()
	st.entry("cdn.example.com").Ticks = config.Get().Sense.RestrictedTicks - 1
	old := probeURL
	probeURL = func(string) string { return artifact.URL }
	t.Cleanup(func() { probeURL = old })
	if flips = tk.probeAll(st, []candidate{{host: "cdn.example.com", hits: 5}}); len(flips) != 1 || flips[0].url != "" {
		t.Errorf("flips = %+v, хочется пустой URL у журнального кандидата", flips)
	}
}

func TestRunVerifiesAPinOnItsOwnURL(t *testing.T) {
	// The pin's verification repeats the request the pin was measured with,
	// not the https root the CDN refuses.
	var asked atomic.Value
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Store(r.URL.String())
		if r.URL.Path == "/artifact.bin" {
			w.WriteHeader(http.StatusOK)
			return
		}
		http.Error(w, "root is forbidden", http.StatusForbidden)
	}))
	defer proxy.Close()
	paths := livePaths(t, pinnedHosts, "")
	os.WriteFile(paths.Servers, []byte(twoServers), 0o600)
	os.WriteFile(paths.Pin, []byte(`{"tag":"sova-eu-28","history":{}}`), 0o600)
	os.WriteFile(paths.DomainPins, []byte(`{"domains":{"cdn.example.com":{"tag":"sova-eu-28","since":"2026-12-21T00:00:00Z","checked":"2026-12-21T00:00:00Z","url":"http://cdn.example.com/artifact.bin"}}}`), 0o600)
	if _, _, err := run(t, paths, seams{proxy: proxy.URL, liveProxy: proxy.URL}, false); err != nil {
		t.Fatal(err)
	}
	if got := asked.Load(); got != "http://cdn.example.com/artifact.bin" {
		t.Errorf("проверка закрепления спросила %v, хочется URL закрепления", got)
	}
	pins, _ := domainpin.Load(paths.DomainPins)
	if e := pins.Domains["cdn.example.com"]; e == nil || e.Fails != 0 || e.Checked == "2026-12-21T00:00:00Z" {
		t.Errorf("проверка не записалась: %+v", e)
	}
}

func TestRunDropsPinsOfDomainsThatLeftTheHostsList(t *testing.T) {
	// The release recipe (or a hand edit) takes a domain out of hosts; its
	// pin must go with it. Verified through the ordinary inbound, the pin of
	// an unlisted domain rides the direct path, fails, and re-pins into a
	// restart for a config that did not change.
	paths := livePaths(t, manualHosts, "")
	os.WriteFile(paths.Servers, []byte(twoServers), 0o600)
	os.WriteFile(paths.Pin, []byte(`{"tag":"sova-eu-28","history":{}}`), 0o600)
	os.WriteFile(paths.DomainPins, []byte(`{"domains":{"netflix.com":{"tag":"sova-md","since":"2026-12-21T00:00:00Z","checked":"2026-12-21T00:00:00Z","fails":1}}}`), 0o600)
	var hits atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Error(w, "unlisted: direct would refuse", http.StatusForbidden)
	}))
	defer proxy.Close()

	var calls, sweeps int
	sweep := func(string, string, string) (string, error) { sweeps++; return "sova-md", nil }
	out, _, err := run(t, paths, seams{proxy: proxy.URL, liveProxy: proxy.URL, apply: countApply(&calls, false), sweep: sweep}, false)
	if err != nil {
		t.Fatal(err)
	}
	pins, _ := domainpin.Load(paths.DomainPins)
	if _, kept := pins.Domains["netflix.com"]; kept {
		t.Errorf("сирот-закрепление осталось: %+v", pins.Domains)
	}
	if calls != 0 || sweeps != 0 || hits.Load() != 0 {
		t.Errorf("сирот повёрен (%d), перебран (%d), Apply (%d): конфиг не менялся", hits.Load(), sweeps, calls)
	}
	if !strings.Contains(out, "домена больше нет в hosts, закрепление за sova-md удалено") {
		t.Errorf("нет сообщения об удалении: %s", out)
	}
}

func TestRunRepinsToGlobalBeforeSweeping(t *testing.T) {
	// Пин умер, глобальный таргет за домен отвечает: перекладка одним
	// запросом, без перебора — так сайты мигрируют вслед за пином.
	// Пробы идут на локальный http-origin: https-таргет потребовал бы TLS
	// поверх заглушки-прокси, и репойнт не смог бы ответить.
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "hello")
	}))
	defer origin.Close()
	old := probeURL
	probeURL = func(string) string { return origin.URL }
	t.Cleanup(func() { probeURL = old })

	paths := livePaths(t, pinnedHosts, "")
	os.WriteFile(paths.Servers, []byte(twoServers), 0o600)
	os.WriteFile(paths.Pin, []byte(`{"tag":"sova-eu-28","history":{}}`), 0o600)
	okProxy := fakeRouter(t, http.StatusOK)
	deadPin := fakeRouter(t, http.StatusForbidden)
	checked := time.Now().Add(-40 * time.Minute).UTC().Format(time.RFC3339)
	os.WriteFile(paths.DomainPins, []byte(fmt.Sprintf(`{"domains":{"netflix.com":{"tag":"sova-nl","since":"2026-12-21T00:00:00Z","checked":%q,"fails":1}}}`, checked)), 0o644)

	sweeps := 0
	sweep := func(string, string, string) (string, error) {
		sweeps++
		return "", nil
	}
	var calls int
	out, _, err := run(t, paths, seams{proxy: okProxy, liveProxy: deadPin, sweep: sweep, apply: countApply(&calls, false)}, false)
	if err != nil {
		t.Fatal(err)
	}
	if sweeps != 0 {
		t.Errorf("глобальный таргет отвечал, а перебор вызван %d раз", sweeps)
	}
	if calls != 1 {
		t.Errorf("перекладка без Apply (%d вызовов)", calls)
	}
	pins := read(t, paths.DomainPins)
	if !strings.Contains(pins, `"sova-eu-28"`) || strings.Contains(pins, `"sova-nl"`) {
		t.Errorf("пин не переложился на глобальный таргет:\n%s", pins)
	}
	if !strings.Contains(out, "перекладываю с sova-nl") {
		t.Errorf("нет сообщения о перекладке: %s", out)
	}
}

func TestRunForcesPinCheckOnGlobalChange(t *testing.T) {
	// Смена глобального пина — все закрепления к проверке на этом тике,
	// свежий checked не помеха: сайты должны переехать за тик. Проверка идёт
	// на локальный http-origin: https-таргет потребовал бы TLS поверх
	// заглушки-прокси, и живой пин читался бы как мёртвый.
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "hello")
	}))
	defer origin.Close()
	old := probeURL
	probeURL = func(string) string { return origin.URL }
	t.Cleanup(func() { probeURL = old })

	paths := livePaths(t, pinnedHosts, "")
	os.WriteFile(paths.Servers, []byte(twoServers), 0o600)
	os.WriteFile(paths.Pin, []byte(`{"tag":"sova-eu-28","history":{}}`), 0o600)
	proxy := fakeRouter(t, http.StatusOK)
	checked := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	before := fmt.Sprintf(`{"domains":{"netflix.com":{"tag":"sova-eu-28","since":"2026-12-21T00:00:00Z","checked":%q}}}`, checked)
	os.WriteFile(paths.DomainPins, []byte(before), 0o644)
	st := empty()
	st.Global = "sova-old"
	if err := st.Save(paths.Sense); err != nil {
		t.Fatal(err)
	}

	var calls int
	if _, _, err := run(t, paths, seams{proxy: proxy, liveProxy: proxy, apply: countApply(&calls, false)}, false); err != nil {
		t.Fatal(err)
	}
	if calls != 0 {
		t.Errorf("живой пин дошёл до Apply (%d вызовов)", calls)
	}
	// The verification rewrote the file: a fresh checked and no failure.
	after := read(t, paths.DomainPins)
	if after == before {
		t.Fatalf("проверка при смене глобального таргета не случилась:\n%s", after)
	}
	pins, _ := domainpin.Load(paths.DomainPins)
	if e := pins.Domains["netflix.com"]; e == nil || e.Checked == checked || e.Fails != 0 || e.Since != "2026-12-21T00:00:00Z" {
		t.Errorf("пин после проверки: %+v", e)
	}
	if st, _ := Load(paths.Sense); st.Global != "sova-eu-28" {
		t.Errorf("глобальный таргет не записан: %q", st.Global)
	}
}

func TestFirstPinForcesVerification(t *testing.T) {
	// The first selected.json is a change of the global target too: the pins
	// of the balancer days move onto the pin in the same tick.
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "hello")
	}))
	defer origin.Close()
	old := probeURL
	probeURL = func(string) string { return origin.URL }
	t.Cleanup(func() { probeURL = old })

	paths := livePaths(t, pinnedHosts, "")
	os.WriteFile(paths.Servers, []byte(twoServers), 0o600)
	os.WriteFile(paths.Pin, []byte(`{"tag":"sova-eu-28","history":{}}`), 0o600)
	proxy := fakeRouter(t, http.StatusOK)
	checked := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	os.WriteFile(paths.DomainPins, []byte(fmt.Sprintf(`{"domains":{"netflix.com":{"tag":"sova-md","since":"2026-12-21T00:00:00Z","checked":%q}}}`, checked)), 0o644)
	var calls int
	if _, _, err := run(t, paths, seams{proxy: proxy, liveProxy: proxy, apply: countApply(&calls, false)}, false); err != nil {
		t.Fatal(err)
	}
	pins, _ := domainpin.Load(paths.DomainPins)
	if e := pins.Domains["netflix.com"]; e == nil || e.Checked == checked || e.Fails != 0 {
		t.Errorf("первое появление пина не проверило закрепления: %+v", e)
	}
}

func TestRunShopsWhenRouterCannotServe(t *testing.T) {
	// Случай www.netflix.com: прямая сторона ограничена, таргет VPN сам не
	// отвечает (шилд скинул его exit) — перебор находит сервер, домен
	// переворачивается сразу и закрепляется за ответившим.
	paths := livePaths(t, manualHosts, journal("www.netflix.com", 5))
	os.WriteFile(paths.Servers, []byte(twoServers), 0o600)
	useRestrictedURL(t)

	sweeps := 0
	sweep := func(host, rawURL, current string) (string, error) {
		sweeps++
		if host != "www.netflix.com" || rawURL != restrictedURL || current != "" {
			t.Errorf("sweep(%q, %q, %q)", host, rawURL, current)
		}
		return "sova-md", nil
	}
	var calls int
	out, _, err := run(t, paths, seams{proxy: deadProxy(t), sweep: sweep, apply: countApply(&calls, false)}, false)
	if err != nil {
		t.Fatal(err)
	}
	if sweeps != 1 {
		t.Errorf("перебор вызван %d раз", sweeps)
	}
	if calls != 1 {
		t.Fatalf("Apply вызван %d раз, хочется 1: %s", calls, out)
	}
	if got := read(t, paths.Hosts); !strings.Contains(got, "www.netflix.com # с ") {
		t.Errorf("hosts без новой записи:\n%s", got)
	}
	pins, _ := domainpin.Load(paths.DomainPins)
	if e := pins.Domains["www.netflix.com"]; e == nil || e.Tag != "sova-md" || e.Identity == "" {
		t.Errorf("domain-pins.json без закрепления: %+v", e)
	}
	st, err := Load(paths.Sense)
	if err != nil {
		t.Fatal(err)
	}
	if e := st.Domains["www.netflix.com"]; e == nil || !e.Flipped || e.Ticks != 0 {
		t.Errorf("state после shop-flip: %+v", e)
	}
	if !strings.Contains(out, "переворачиваю и закрепляю") {
		t.Errorf("нет сообщения о закреплении: %s", out)
	}
}

func TestRunShopWithoutWinnerKeepsDomainQuiet(t *testing.T) {
	// Ни один сервер не ответил — флипа нет, тик тихий с коротким кулдауном.
	paths := livePaths(t, manualHosts, journal("www.netflix.com", 5))
	os.WriteFile(paths.Servers, []byte(twoServers), 0o600)
	useRestrictedURL(t)

	var calls, sweeps int
	sweep := func(string, string, string) (string, error) { sweeps++; return "", nil }
	if _, _, err := run(t, paths, seams{proxy: deadProxy(t), sweep: sweep, apply: countApply(&calls, false)}, false); err != nil {
		t.Fatal(err)
	}
	if calls != 0 || sweeps != 1 {
		t.Errorf("Apply %d, переборов %d; хочется 0 и 1", calls, sweeps)
	}
	st, err := Load(paths.Sense)
	if err != nil {
		t.Fatal(err)
	}
	if e := st.Domains["www.netflix.com"]; e == nil || e.Verdict != verdictTimeout || e.Ticks != 0 || e.Shopped == "" {
		t.Errorf("тихий тик после пустого перебора: %+v", e)
	}
	if _, err := os.Stat(paths.DomainPins); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("pins-файл создан без победителя: %v", err)
	}
	// The next tick does not sweep it again: an empty sweep is expensive,
	// and the budget must reach the next domain in line.
	if _, _, err := run(t, paths, seams{proxy: deadProxy(t), sweep: sweep, apply: countApply(&calls, false)}, false); err != nil {
		t.Fatal(err)
	}
	if sweeps != 1 {
		t.Errorf("пустой перебор повторен на следующем тике: %d", sweeps)
	}
}

func TestSweepBudgetRotatesBetweenDomains(t *testing.T) {
	// Two domains the router cannot serve: the first sweep finds nobody for
	// the first, and the budget goes to the second in the same tick's order
	// next time — not to the first again and again.
	paths := livePaths(t, manualHosts, journal("a.example.com", 5)+"\n"+journal("b.example.com", 4))
	os.WriteFile(paths.Servers, []byte(twoServers), 0o600)
	useRestrictedURL(t)
	var swept []string
	sweep := func(host, _, _ string) (string, error) {
		swept = append(swept, host)
		if host == "b.example.com" {
			return "sova-md", nil
		}
		return "", nil
	}
	var applies int
	seam := seams{proxy: deadProxy(t), sweep: sweep, apply: countApply(&applies, false)}
	if _, _, err := run(t, paths, seam, false); err != nil {
		t.Fatal(err)
	}
	// Half an hour passes (the timeout clock of both domains runs out); the
	// empty sweep of the first still holds for hours.
	st, _ := Load(paths.Sense)
	for _, host := range []string{"a.example.com", "b.example.com"} {
		if e := st.Domains[host]; e != nil {
			e.Last = time.Now().Add(-31 * time.Minute).UTC().Format(time.RFC3339)
		}
	}
	if err := st.Save(paths.Sense); err != nil {
		t.Fatal(err)
	}
	if _, _, err := run(t, paths, seam, false); err != nil {
		t.Fatal(err)
	}
	if len(swept) != 2 || swept[0] != "a.example.com" || swept[1] != "b.example.com" || applies != 1 {
		t.Errorf("swept = %v, applies %d; хочется [a.example.com b.example.com] и один Apply: бюджет должен перейти к следующему", swept, applies)
	}
}

func TestRunSweepErrorDisablesShoppingAndIsReported(t *testing.T) {
	// Ошибка перебора выключает шопинг до конца тика: второй кандидат не
	// тратит вызов, оба остаются на тихом вердикте — и ошибка видна в логе.
	paths := livePaths(t, manualHosts, journal("a.example.com", 5)+"\n"+journal("b.example.com", 4))
	os.WriteFile(paths.Servers, []byte(twoServers), 0o600)
	useRestrictedURL(t)

	sweeps := 0
	sweep := func(string, string, string) (string, error) {
		sweeps++
		return "", errors.New("xray exited before its inbounds came up: invalid UUID: " + idEU)
	}
	_, errOut, err := run(t, paths, seams{proxy: deadProxy(t), sweep: sweep}, false)
	if err != nil {
		t.Fatal(err)
	}
	if sweeps != 1 {
		t.Errorf("перебор вызван %d раз, хочется 1: сломанный должен отключаться", sweeps)
	}
	if !strings.Contains(errOut, "vpn-sense: перебор a.example.com не удался: xray exited before its inbounds came up: invalid UUID: ***") {
		t.Errorf("ошибка перебора не в логе или не отредактирована: %q", errOut)
	}
	if strings.Contains(errOut, idEU) {
		t.Errorf("учётные данные из диагноза xray попали в лог: %q", errOut)
	}
	st, err := Load(paths.Sense)
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"a.example.com", "b.example.com"} {
		if e := st.Domains[host]; e == nil || e.Verdict != verdictTimeout || e.Flipped {
			t.Errorf("%s: тихий тик без перебора: %+v", host, e)
		}
	}
}

func TestRunVerifiesDuePin(t *testing.T) {
	// Пин просрочен (12 ч) и отвечает: checked обновляется, Apply не нужен.
	// Заглушка-роутер отвечает на любой http-запрос; https-таргет потребовал
	// бы TLS поверх заглушки, поэтому проверка идёт на локальный origin.
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "hello")
	}))
	defer origin.Close()
	old := probeURL
	probeURL = func(string) string { return origin.URL }
	t.Cleanup(func() { probeURL = old })

	paths := livePaths(t, pinnedHosts, "")
	os.WriteFile(paths.Servers, []byte(twoServers), 0o600)
	proxy := fakeRouter(t, http.StatusOK)
	os.WriteFile(paths.DomainPins, []byte(`{"domains":{"netflix.com":{"tag":"sova-nl","since":"2026-12-21T00:00:00Z","checked":"2026-12-21T00:00:00Z"}}}`), 0o644)

	var calls int
	if _, _, err := run(t, paths, seams{proxy: proxy, liveProxy: proxy, apply: countApply(&calls, false)}, false); err != nil {
		t.Fatal(err)
	}
	if calls != 0 {
		t.Errorf("Apply вызван %d раз при живом пине", calls)
	}
	// A pin that answers is verified silently; the file is the record.
	after, _ := domainpin.Load(paths.DomainPins)
	e := after.Domains["netflix.com"]
	// checked переезжает на сейчас, since остаётся датой закрепления.
	if e == nil || e.Tag != "sova-nl" || e.Checked == "2026-12-21T00:00:00Z" || e.Since != "2026-12-21T00:00:00Z" || e.Fails != 0 {
		t.Errorf("проверка не записалась или пин потерялся: %+v", e)
	}
}

func TestRunRepinsAfterTwoFailedVerifications(t *testing.T) {
	// Вторая неудача подряд — перебор: отвечает другой сервер, домен
	// перекладывается, конфиг пересобирается.
	paths := livePaths(t, pinnedHosts, "")
	os.WriteFile(paths.Servers, []byte(twoServers), 0o600)
	proxy := fakeRouter(t, http.StatusForbidden)
	checked := time.Now().Add(-40 * time.Minute).UTC().Format(time.RFC3339)
	since := time.Now().Add(-26 * time.Hour).UTC().Format(time.RFC3339)
	os.WriteFile(paths.DomainPins, []byte(fmt.Sprintf(`{"domains":{"netflix.com":{"tag":"sova-nl","since":%q,"checked":%q,"fails":1}}}`, since, checked)), 0o644)

	sweeps := 0
	sweep := func(host, rawURL, current string) (string, error) {
		sweeps++
		if current != "sova-nl" {
			t.Errorf("перебор без текущего пина: current=%q", current)
		}
		return "sova-md", nil
	}
	var calls int
	out, _, err := run(t, paths, seams{proxy: proxy, liveProxy: proxy, sweep: sweep, apply: countApply(&calls, false)}, false)
	if err != nil {
		t.Fatal(err)
	}
	if sweeps != 1 {
		t.Errorf("перебор вызван %d раз", sweeps)
	}
	if calls != 1 {
		t.Errorf("перекладка без Apply (%d вызовов)", calls)
	}
	pins := read(t, paths.DomainPins)
	if !strings.Contains(pins, `"sova-md"`) || strings.Contains(pins, `"fails"`) {
		t.Errorf("пин не переложился:\n%s", pins)
	}
	if !strings.Contains(out, "закрепляю sova-md") {
		t.Errorf("нет сообщения о перекладке: %s", out)
	}
}

func TestRunKeepsPinConfirmedBySweep(t *testing.T) {
	// Перебор подтвердил текущий сервер — пин остаётся, конфиг не дёргается:
	// переранжирование одинаковых серверов лишь перезапускало бы роутер.
	paths := livePaths(t, pinnedHosts, "")
	os.WriteFile(paths.Servers, []byte(twoServers), 0o600)
	proxy := fakeRouter(t, http.StatusForbidden)
	checked := time.Now().Add(-40 * time.Minute).UTC().Format(time.RFC3339)
	os.WriteFile(paths.DomainPins, []byte(fmt.Sprintf(`{"domains":{"netflix.com":{"tag":"sova-nl","since":"2026-12-21T00:00:00Z","checked":%q,"fails":1}}}`, checked)), 0o644)

	var calls int
	sweep := func(string, string, string) (string, error) { return "sova-nl", nil }
	if _, _, err := run(t, paths, seams{proxy: proxy, liveProxy: proxy, sweep: sweep, apply: countApply(&calls, false)}, false); err != nil {
		t.Fatal(err)
	}
	if calls != 0 {
		t.Errorf("подтверждённый пин дошёл до Apply (%d вызовов)", calls)
	}
	pins := read(t, paths.DomainPins)
	if !strings.Contains(pins, `"sova-nl"`) || strings.Contains(pins, `"fails"`) {
		t.Errorf("подтверждение не сбросило счётчик:\n%s", pins)
	}
}

func TestRunSkipsFreshPin(t *testing.T) {
	// Свежий пин (проверен час назад) не проверяется вовсе: ни запроса, ни записи.
	paths := livePaths(t, pinnedHosts, "")
	os.WriteFile(paths.Servers, []byte(twoServers), 0o600)
	os.WriteFile(paths.Pin, []byte(`{"tag":"sova-nl","history":{}}`), 0o600) // the pin's tag is the global one: no forced check
	var hits atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer proxy.Close()
	checked := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	raw := fmt.Sprintf(`{"domains":{"netflix.com":{"tag":"sova-nl","since":"2026-12-21T00:00:00Z","checked":%q}}}`, checked)
	os.WriteFile(paths.DomainPins, []byte(raw), 0o644)

	if _, _, err := run(t, paths, seams{proxy: proxy.URL, liveProxy: proxy.URL}, false); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 0 {
		t.Errorf("свежий пин проверен %d раз", hits.Load())
	}
	if got := read(t, paths.DomainPins); got != raw {
		t.Errorf("файл перезаписан без проверки:\n%s", got)
	}
}

func TestRunRollbackRestoresPins(t *testing.T) {
	// Отклонённый конфиг откатывает и секцию, и pins-файл: роутер остаётся
	// ровно на том, на чём работал.
	paths := livePaths(t, manualHosts, journal("www.netflix.com", 5))
	os.WriteFile(paths.Servers, []byte(twoServers), 0o600)
	useRestrictedURL(t)

	var calls int
	sweep := func(string, string, string) (string, error) { return "sova-md", nil }
	if _, _, err := run(t, paths, seams{proxy: deadProxy(t), sweep: sweep, apply: countApply(&calls, true)}, false); err == nil {
		t.Fatal("отклонённый конфиг должен быть ошибкой")
	}
	if _, err := os.Stat(paths.DomainPins); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("pins-файл не откатился: %v", err)
	}
	if got := read(t, paths.Hosts); strings.Contains(got, hosts.Marker()) {
		t.Errorf("hosts не откачен:\n%s", got)
	}
}

func TestRunRollbackRestoresAnExistingPinsFile(t *testing.T) {
	// A pins file that was there comes back as it was, byte for byte; the
	// hosts backup is gone after the rollback too.
	paths := livePaths(t, manualHosts, journal("www.netflix.com", 5))
	os.WriteFile(paths.Servers, []byte(twoServers), 0o600)
	useRestrictedURL(t)
	before := `{"domains":{"other.example.com":{"tag":"sova-md","since":"2026-12-21T00:00:00Z","checked":"2026-12-21T00:00:00Z"}}}`
	os.WriteFile(paths.DomainPins, []byte(before), 0o600)

	var calls int
	sweep := func(string, string, string) (string, error) { return "sova-md", nil }
	if _, _, err := run(t, paths, seams{proxy: deadProxy(t), sweep: sweep, apply: countApply(&calls, true)}, false); err == nil {
		t.Fatal("отклонённый конфиг должен быть ошибкой")
	}
	if got := read(t, paths.DomainPins); got != before {
		t.Errorf("pins-файл не откачен:\n%s\nхочется:\n%s", got, before)
	}
	if _, err := os.Stat(paths.Hosts + config.Get().Files.BackupSuffix); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("копия hosts осталась после отката: %v", err)
	}
}

func TestRunRollsPinsBackWhenTheSaveFails(t *testing.T) {
	// pins.Save failing after the section was rewritten must not leave the
	// domain in hosts without its pin: hosts goes back too, backup file and
	// all.
	paths := livePaths(t, manualHosts, journal("target.example.com", 5))
	os.WriteFile(paths.Servers, []byte(twoServers), 0o600)
	os.WriteFile(paths.Pin, []byte(`{"tag":"sova-eu-28","history":{}}`), 0o600)
	proxy := fakeRouter(t, http.StatusOK)
	useRestrictedURL(t)
	before := read(t, paths.Hosts)
	st := empty()
	st.entry("target.example.com").Ticks = config.Get().Sense.RestrictedTicks
	if err := st.Save(paths.Sense); err != nil {
		t.Fatal(err)
	}
	// A stale temporary file that cannot be moved aside: every atomic write
	// of the pins fails from here on.
	if err := os.Mkdir(paths.DomainPins+".tmp", 0o700); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(paths.DomainPins+".tmp", "stuck"), nil, 0o600)

	var calls int
	if _, _, err := run(t, paths, seams{proxy: proxy, apply: countApply(&calls, false)}, false); err == nil {
		t.Fatal("невозможная запись закреплений должна быть ошибкой")
	}
	if calls != 0 {
		t.Errorf("Apply вызван %d раз без сохранённых закреплений", calls)
	}
	if got := read(t, paths.Hosts); got != before {
		t.Errorf("hosts не откачен после отказа pins.Save:\n%s", got)
	}
	if _, err := os.Stat(paths.Hosts + config.Get().Files.BackupSuffix); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("копия hosts осталась: %v", err)
	}
}

func TestRunReleasesSubdomainsOfAnExcludedDomain(t *testing.T) {
	// The recipe is written for exactly this: the site flipped as www.x,
	// the user excludes x. The exclusion covers subdomains everywhere else;
	// release must too.
	paths := livePaths(t, manualHosts+hosts.Marker()+"\n"+config.Get().Hosts.Note+"\n"+config.Get().Hosts.Recipe+"\nwww.example.com # с 2026-12-20\napi.example.com # с 2026-12-20\n", "")
	os.WriteFile(paths.Servers, []byte(twoServers), 0o600)
	os.WriteFile(paths.Pin, []byte(`{"tag":"sova-eu-28","history":{}}`), 0o600)
	os.WriteFile(paths.DomainPins, []byte(`{"domains":{"www.example.com":{"tag":"sova-eu-28","since":"2026-12-21T00:00:00Z"}}}`), 0o600)
	os.WriteFile(paths.Watch, []byte("-example.com\n"), 0o600)
	proxy := fakeRouter(t, http.StatusOK)
	st := empty()
	for _, host := range []string{"www.example.com", "api.example.com"} {
		e := st.entry(host)
		e.Flipped, e.Since = true, "2026-12-20T00:00:00Z"
	}
	if err := st.Save(paths.Sense); err != nil {
		t.Fatal(err)
	}

	var calls int
	out, _, err := run(t, paths, seams{proxy: proxy, liveProxy: proxy, apply: countApply(&calls, false)}, false)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("Apply вызван %d раз, хочется 1: секция изменилась", calls)
	}
	if got := read(t, paths.Hosts); got != manualHosts {
		t.Errorf("поддомены не вернулись на прямой доступ:\n%s", got)
	}
	pins, _ := domainpin.Load(paths.DomainPins)
	if len(pins.Domains) != 0 {
		t.Errorf("закрепление поддомена не удалено: %+v", pins.Domains)
	}
	st, _ = Load(paths.Sense)
	if e := st.Domains["www.example.com"]; e == nil || e.Flipped {
		t.Errorf("www.example.com всё ещё перевёрнут: %+v", e)
	}
	if strings.Count(out, "возвращаю на прямой доступ") != 2 || !strings.Contains(out, "www.example.com: исключён в watch, закрепление удалено") {
		t.Errorf("нет сообщений о возврате: %s", out)
	}
}

func TestSweepBudgetRotatesForSilentDomains(t *testing.T) {
	// The H-4 class: a CDN whose root answers 403 on every exit, a direct
	// path that is restricted, and two such domains. The first takes the
	// sweep and finds nobody; after the silent clock runs out the sweep
	// clock must still hold it, or it takes the budget again every time.
	paths := livePaths(t, manualHosts, journal("a.example.com", 5)+"\n"+journal("b.example.com", 4))
	os.WriteFile(paths.Servers, []byte(twoServers), 0o600)
	useRestrictedURL(t)
	silentProxy := fakeRouter(t, http.StatusForbidden)
	var swept []string
	sweep := func(host, _, _ string) (string, error) {
		swept = append(swept, host)
		if host == "b.example.com" {
			return "sova-md", nil
		}
		return "", nil
	}
	var applies int
	seam := seams{proxy: silentProxy, sweep: sweep, apply: countApply(&applies, false)}
	if _, _, err := run(t, paths, seam, false); err != nil {
		t.Fatal(err)
	}
	// Seven hours pass: past the silent clock, well inside the sweep clock.
	st, _ := Load(paths.Sense)
	for _, host := range []string{"a.example.com", "b.example.com"} {
		if e := st.Domains[host]; e != nil {
			e.Last = time.Now().Add(-7 * time.Hour).UTC().Format(time.RFC3339)
		}
	}
	if err := st.Save(paths.Sense); err != nil {
		t.Fatal(err)
	}
	if _, _, err := run(t, paths, seam, false); err != nil {
		t.Fatal(err)
	}
	if len(swept) != 2 || swept[0] != "a.example.com" || swept[1] != "b.example.com" || applies != 1 {
		t.Errorf("swept = %v, applies %d; хочется [a b] и один Apply: бюджет должен перейти к следующему", swept, applies)
	}
}

func TestRunRescuesAHandWrittenLineBelowTheMarker(t *testing.T) {
	// A line appended below the marker carries no date: it was not written
	// here. At the next rewrite it moves above the marker as it was written,
	// comment included, instead of being erased or adopted.
	paths := livePaths(t, manualHosts+hosts.Marker()+"\n"+config.Get().Hosts.Note+"\n"+config.Get().Hosts.Recipe+"\na.example.com # с 2026-12-20\nappended.example.com # мой комментарий\n", journal("b.example.com", 5))
	os.WriteFile(paths.Servers, []byte(twoServers), 0o600)
	proxy := fakeRouter(t, http.StatusOK)
	useRestrictedURL(t)
	st := empty()
	ae := st.entry("a.example.com")
	ae.Flipped, ae.Since = true, "2026-12-20T00:00:00Z"
	if err := st.Save(paths.Sense); err != nil {
		t.Fatal(err)
	}

	var calls int
	var out string
	var err error
	for range 3 {
		if out, _, err = run(t, paths, seams{proxy: proxy, apply: countApply(&calls, false)}, false); err != nil {
			t.Fatal(err)
		}
	}
	hostsText := read(t, paths.Hosts)
	marker := strings.Index(hostsText, hosts.Marker())
	if appended := strings.Index(hostsText, "appended.example.com # мой комментарий\n"); appended < 0 || appended > marker || strings.Count(hostsText, "appended.example.com") != 1 {
		t.Errorf("дописанная строка не перенесена над маркер как была:\n%s", hostsText)
	}
	if !strings.Contains(hostsText, config.Get().Hosts.Rescued) || !strings.Contains(hostsText, "a.example.com # с 2026-12-20") || !strings.Contains(hostsText, "b.example.com # с ") {
		t.Errorf("секция после переноса:\n%s", hostsText)
	}
	if !strings.Contains(out, "перенесены в ручную часть: appended.example.com # мой комментарий") || strings.Contains(out, "усыновляю: appended") {
		t.Errorf("нет сообщения о переносе, или строка усыновлена: %s", out)
	}
	// Above the marker it is a manual entry: never a candidate again.
	if out, _, err = run(t, paths, seams{proxy: proxy, apply: countApply(&calls, false)}, false); err != nil || strings.Contains(out, "appended.example.com:") {
		t.Errorf("перенесённая строка снова кандидат: %s (%v)", out, err)
	}
}

func TestRunKeepsAPinOnASectionDomain(t *testing.T) {
	// A flipped domain lives in the section, not above the marker: its pin
	// has a rule in the config and is verified like any other.
	paths := livePaths(t, manualHosts+hosts.Marker()+"\n"+config.Get().Hosts.Note+"\n"+config.Get().Hosts.Recipe+"\ncdn.example.com # с 2026-12-20\n", "")
	os.WriteFile(paths.Servers, []byte(twoServers), 0o600)
	os.WriteFile(paths.Pin, []byte(`{"tag":"sova-eu-28","history":{}}`), 0o600)
	os.WriteFile(paths.DomainPins, []byte(`{"domains":{"cdn.example.com":{"tag":"sova-md","since":"2026-12-21T00:00:00Z","checked":"2026-12-21T00:00:00Z"}}}`), 0o600)
	dead := fakeRouter(t, http.StatusForbidden)
	st := empty()
	e := st.entry("cdn.example.com")
	e.Flipped, e.Since = true, "2026-12-20T00:00:00Z"
	if err := st.Save(paths.Sense); err != nil {
		t.Fatal(err)
	}
	out, _, err := run(t, paths, seams{proxy: dead, liveProxy: dead}, false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "cdn.example.com: закреплённый сервер sova-md не ответил") || strings.Contains(out, "закрепление за sova-md удалено") {
		t.Errorf("пин секционного домена не проверен или удалён: %s", out)
	}
}

func TestRunDropsAPinUnderAManualRule(t *testing.T) {
	// The builder routes a pin only for a name the hosts list carries
	// exactly: a pin on www.youtube.com under the manual youtube.com has no
	// rule, and verifying it would judge a path the pin does not control.
	paths := livePaths(t, manualHosts, "")
	os.WriteFile(paths.Servers, []byte(twoServers), 0o600)
	os.WriteFile(paths.Pin, []byte(`{"tag":"sova-eu-28","history":{}}`), 0o600)
	os.WriteFile(paths.DomainPins, []byte(`{"domains":{"www.youtube.com":{"tag":"sova-md","since":"2026-12-21T00:00:00Z","checked":"2026-12-21T00:00:00Z"}}}`), 0o600)
	var hits atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Error(w, "unlisted", http.StatusForbidden)
	}))
	defer proxy.Close()
	out, _, err := run(t, paths, seams{proxy: proxy.URL, liveProxy: proxy.URL}, false)
	if err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 0 || !strings.Contains(out, "www.youtube.com: домена больше нет в hosts, закрепление за sova-md удалено") {
		t.Errorf("пин под ручным правилом проверен (%d) или не удалён: %s", hits.Load(), out)
	}
}

func TestRunDoesNotFlipBySweepWithoutAPinsFile(t *testing.T) {
	// The sweep found a server, but the answer cannot be recorded: the
	// domain stays off the VPN rather than riding the target that just
	// refused it, and the log does not claim a pin.
	paths := livePaths(t, manualHosts, journal("www.netflix.com", 5))
	os.WriteFile(paths.Servers, []byte(twoServers), 0o600)
	os.WriteFile(paths.DomainPins, []byte("{oops"), 0o600)
	useRestrictedURL(t)
	sweep := func(string, string, string) (string, error) { return "sova-md", nil }
	var calls int
	out, errOut, err := run(t, paths, seams{proxy: deadProxy(t), sweep: sweep, apply: countApply(&calls, false)}, false)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 0 || strings.Contains(read(t, paths.Hosts), hosts.Marker()) {
		t.Errorf("домен уехал в hosts без закрепления: applies %d", calls)
	}
	if !strings.Contains(errOut, "domain-pins.json не читается — закрепить нельзя, домен ждёт") {
		t.Errorf("stderr = %q", errOut)
	}
	if strings.Contains(out, "переворачиваю и закрепляю") {
		t.Errorf("лог обещает закрепление, которого нет: %s", out)
	}
}

func TestRunDoesNotLogTheProbeURL(t *testing.T) {
	// A pin URL may carry a query; a transport error repeats the whole URL
	// unless it is unwrapped before it reaches the log.
	paths := livePaths(t, pinnedHosts, "")
	os.WriteFile(paths.Servers, []byte(twoServers), 0o600)
	os.WriteFile(paths.Pin, []byte(`{"tag":"sova-eu-28","history":{}}`), 0o600)
	os.WriteFile(paths.DomainPins, []byte(`{"domains":{"cdn.example.com":{"tag":"sova-eu-28","since":"2026-12-21T00:00:00Z","checked":"2026-12-21T00:00:00Z","url":"http://127.0.0.1:1/artifact.bin?token=QUERY-SECRET"}}}`), 0o600)
	out, _, err := run(t, paths, seams{proxy: deadProxy(t), liveProxy: deadProxy(t)}, false)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "QUERY-SECRET") || !strings.Contains(out, "cdn.example.com: закреплённый сервер sova-eu-28 не ответил (") {
		t.Errorf("URL с токеном попал в лог или вердикта нет: %s", out)
	}
}

func TestRunKeepsAPinAlreadyOnTheGlobalTarget(t *testing.T) {
	// Two failures on a pin that already rides the global target: the cheap
	// re-pin is no move at all, so the sweep decides.
	paths := livePaths(t, pinnedHosts, "")
	os.WriteFile(paths.Servers, []byte(twoServers), 0o600)
	os.WriteFile(paths.Pin, []byte(`{"tag":"sova-eu-28","history":{}}`), 0o600)
	dead := fakeRouter(t, http.StatusForbidden)
	checked := time.Now().Add(-40 * time.Minute).UTC().Format(time.RFC3339)
	os.WriteFile(paths.DomainPins, []byte(fmt.Sprintf(`{"domains":{"netflix.com":{"tag":"sova-eu-28","since":"2026-12-21T00:00:00Z","checked":%q,"fails":1}}}`, checked)), 0o600)
	sweeps := 0
	sweep := func(string, string, string) (string, error) { sweeps++; return "sova-md", nil }
	var calls int
	out, _, err := run(t, paths, seams{proxy: dead, liveProxy: dead, sweep: sweep, apply: countApply(&calls, false)}, false)
	if err != nil {
		t.Fatal(err)
	}
	if sweeps != 1 || calls != 1 || strings.Contains(out, "перекладываю") || !strings.Contains(out, "закрепляю sova-md") {
		t.Errorf("sweeps %d, applies %d, out: %s", sweeps, calls, out)
	}
}

func TestMaintainHonoursTheSweepCooldown(t *testing.T) {
	// A pin whose last sweep was empty waits before it takes the budget
	// again; an empty sweep is what starts that wait.
	paths := livePaths(t, pinnedHosts, "")
	os.WriteFile(paths.Servers, []byte(twoServers), 0o600)
	os.WriteFile(paths.Pin, []byte(`{"tag":"sova-eu-28","history":{}}`), 0o600)
	dead := fakeRouter(t, http.StatusForbidden)
	now := time.Now().UTC().Format(time.RFC3339)
	old := time.Now().Add(-40 * time.Minute).UTC().Format(time.RFC3339)
	pin := fmt.Sprintf(`{"domains":{"netflix.com":{"tag":"sova-nl","since":"2026-12-21T00:00:00Z","checked":%q,"fails":1,"shopped":%q}}}`, old, now)
	os.WriteFile(paths.DomainPins, []byte(pin), 0o600)
	sweeps := 0
	sweep := func(string, string, string) (string, error) { sweeps++; return "", nil }
	seam := seams{proxy: dead, liveProxy: dead, sweep: sweep}
	out, _, err := run(t, paths, seam, false)
	if err != nil {
		t.Fatal(err)
	}
	if sweeps != 0 || !strings.Contains(out, "netflix.com: перебор недавно не нашёл сервера, ждём") {
		t.Errorf("sweeps %d, out: %s", sweeps, out)
	}
	// The wait over, and the pin is due again on its retry clock: the sweep
	// runs, comes back empty, and starts a new wait.
	pins, _ := domainpin.Load(paths.DomainPins)
	e := pins.Domains["netflix.com"]
	e.Shopped = time.Now().Add(-13 * time.Hour).UTC().Format(time.RFC3339)
	e.Checked = old
	pins.Save(paths.DomainPins)
	if out, _, err = run(t, paths, seam, false); err != nil || sweeps != 1 || !strings.Contains(out, "ни один сервер не ответил") {
		t.Errorf("sweeps %d, out: %s (%v)", sweeps, out, err)
	}
	pins, _ = domainpin.Load(paths.DomainPins)
	if !pins.RecentlySwept("netflix.com", time.Now(), time.Hour) {
		t.Error("пустой перебор не записан: домен снова возьмёт бюджет на следующем тике")
	}
}

func TestRunDoesNotSweepWhenDirectAnswers(t *testing.T) {
	// The sweep is for a domain the direct path restricts; a domain that
	// answers directly is simply available, whatever the router does: no
	// sweep, the counter resets, and the healthy clock holds it.
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "hello")
	}))
	defer origin.Close()
	old := probeURL
	probeURL = func(string) string { return origin.URL }
	t.Cleanup(func() { probeURL = old })
	paths := livePaths(t, manualHosts, journal("ok.example.com", 5))
	os.WriteFile(paths.Servers, []byte(twoServers), 0o600)
	st := empty()
	st.entry("ok.example.com").Ticks = 2 // a restricted streak the silent router must not carry over
	if err := st.Save(paths.Sense); err != nil {
		t.Fatal(err)
	}
	sweeps := 0
	sweep := func(string, string, string) (string, error) { sweeps++; return "sova-md", nil }
	out, _, err := run(t, paths, seams{proxy: deadProxy(t), sweep: sweep}, false)
	if err != nil || sweeps != 0 || !strings.Contains(out, "доступен, счётчик сброшен") {
		t.Errorf("sweeps %d, out: %s (%v)", sweeps, out, err)
	}
	if st, err = Load(paths.Sense); err != nil {
		t.Fatal(err)
	}
	if e := st.Domains["ok.example.com"]; e == nil || e.Verdict != verdictOK || e.Ticks != 0 {
		t.Errorf("доступный домен на молчащем роутере — не «доступен»: %+v", e)
	}
}

func TestStickyRecordsTheFlipURL(t *testing.T) {
	// The pin of a fresh flip carries the URL the flip was measured with:
	// the maintenance repeats that request, not the root.
	tk := newTestTick(t, seams{})
	tk.globalTag = "sova-eu-28"
	tk.pins = &domainpin.Pins{Domains: map[string]*domainpin.Pin{}}
	artifact := "http://cdn.example.com/artifact.bin"
	if !tk.sticky([]flip{{host: "cdn.example.com", url: artifact}, {host: "other.example.com"}}) {
		t.Fatal("sticky reported no change")
	}
	e := tk.pins.Domains["cdn.example.com"]
	if e == nil || e.Tag != "sova-eu-28" || e.URL != artifact || e.Identity == "" {
		t.Errorf("pin = %+v", e)
	}
	if e := tk.pins.Domains["other.example.com"]; e == nil || e.URL != "" {
		t.Errorf("a bare-domain flip must pin with the root fallback: %+v", e)
	}
	tk.globalTag = ""
	if tk.sticky([]flip{{host: "x.example.com"}}) {
		t.Error("on the balancer nothing is pinned")
	}
	tk.pins = nil
	if tk.sticky([]flip{{host: "x.example.com", tag: "sova-md"}}) {
		t.Error("without a readable pins file nothing is pinned")
	}
}

func TestRunMarksAThrottledRouterAsTimeout(t *testing.T) {
	// The router answers 200 but the body stalls, and the direct path is
	// restricted: a dropped connection in disguise, a short cooldown, and
	// no tick for the domain.
	block := make(chan struct{})
	routerProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-block
	}))
	t.Cleanup(func() { close(block); routerProxy.Close() })
	useRestrictedURL(t)
	t.Cleanup(config.Override("[sense]\nprobe_timeout = \"300ms\"\n"))
	paths := livePaths(t, manualHosts, journal("target.example.com", 5))
	os.WriteFile(paths.Servers, []byte(twoServers), 0o600)

	out, _, err := run(t, paths, seams{proxy: routerProxy.URL}, false)
	if err != nil {
		t.Fatal(err)
	}
	st, _ := Load(paths.Sense)
	if e := st.Domains["target.example.com"]; e == nil || e.Verdict != verdictTimeout || e.Ticks != 0 {
		t.Errorf("душёная передача через роутер — не timeout: %+v", e)
	}
	if strings.Contains(out, "ограничен") || !strings.Contains(out, "через VPN ответа нет (передача встала на 0 КБ)") {
		t.Errorf("out: %s", out)
	}
}

func TestCandidatesNeedMinHits(t *testing.T) {
	// Two hits are noise, three are a need — with budget to spare, so it is
	// the threshold and not the cap that decides. Equal counts go by name.
	got := candidates(nil, nil, nil, map[string]int{"two.example.com": 2, "three.example.com": 3, "b.example.com": 3, "a.example.com": 3}, empty(), 10, time.Now())
	var hosts []string
	for _, c := range got {
		hosts = append(hosts, c.host)
	}
	if want := []string{"a.example.com", "b.example.com", "three.example.com"}; !reflect.DeepEqual(hosts, want) {
		t.Errorf("candidates = %v, хотят %v", hosts, want)
	}
}

func TestRunStopsOnACancelledTick(t *testing.T) {
	// SIGTERM during the probes: the tick ends before anything is rewritten.
	paths := livePaths(t, manualHosts, journal("target.example.com", 5))
	os.WriteFile(paths.Servers, []byte(twoServers), 0o600)
	os.WriteFile(paths.Pin, []byte(`{"tag":"sova-eu-28","history":{}}`), 0o600)
	proxy := fakeRouter(t, http.StatusOK)
	useRestrictedURL(t)
	st := empty()
	st.entry("target.example.com").Ticks = config.Get().Sense.RestrictedTicks
	if err := st.Save(paths.Sense); err != nil {
		t.Fatal(err)
	}
	before := read(t, paths.Hosts)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var calls int
	var stdout, stderr bytes.Buffer
	err := Run(ctx, paths, seams{proxy: proxy, apply: countApply(&calls, false)}.options(t, false), &stdout, &stderr)
	if !errors.Is(err, context.Canceled) || calls != 0 || read(t, paths.Hosts) != before {
		t.Errorf("err = %v, applies %d: отменённый тик не должен доходить до Apply", err, calls)
	}
}

func TestCandidatesOrderAndFilters(t *testing.T) {
	manual := []string{"covered.example.com"}
	journalCounts := map[string]int{
		"a.example.com": 5, "e.example.com": 4, "b.example.com": 3, "c.example.com": 2,
		"covered.example.com": 9, "loc.local": 9, "cool.example.com": 9,
	}
	watchC := []candidate{{host: "d.example.com", hits: watchHits}, {host: "a.example.com", hits: watchHits}}
	st := empty()
	fe := st.entry("b.example.com")
	fe.Flipped = true
	ce := st.entry("cool.example.com")
	ce.Ticks, ce.Verdict = 0, verdictOK
	ce.Last = time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)

	got := candidates(manual, nil, watchC, journalCounts, st, 3, time.Now())
	var hosts []string
	for _, c := range got {
		hosts = append(hosts, c.host)
	}
	// watch первым, затем журнал по обращениям; покрытый, локальный,
	// перевёрнутый и охлаждённый домены не проходят.
	want := []string{"d.example.com", "a.example.com", "e.example.com"}
	if len(hosts) != len(want) {
		t.Fatalf("candidates = %v, хочется %v", hosts, want)
	}
	for i := range want {
		if hosts[i] != want[i] {
			t.Errorf("candidates[%d] = %s, хочется %s", i, hosts[i], want[i])
		}
	}
	if got[0].hits != watchHits {
		t.Errorf("у watch-кандидата нет счётчика журнала, а не %d", got[0].hits)
	}
}
