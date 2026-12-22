package sense

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/domainpin"
	"vpn-agent/internal/warp"
)

// challengeRouter stands in for a Cloudflare front that offers a managed
// challenge instead of the site.
func challengeRouter(t *testing.T) string {
	t.Helper()
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("cf-mitigated", "challenge")
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(proxy.Close)
	return proxy.URL
}

// countingRouter is fakeRouter that counts the requests it was asked.
func countingRouter(t *testing.T, status int32, asked *atomic.Int32) string {
	t.Helper()
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Host == "" {
			http.Error(w, "not a proxy request: "+r.URL.String(), http.StatusBadRequest)
			return
		}
		asked.Add(1)
		w.WriteHeader(int(status))
	}))
	t.Cleanup(proxy.Close)
	return proxy.URL
}

func testWarp() *warp.Profile {
	return &warp.Profile{
		PrivateKey: "yL0kApRiZW4VFfNkKAQ/nYxnMFT3AH0dfVkj1GAlr1k=",
		Address:    []string{"172.16.0.2/32", "2606:4700:110:81f3:2a5b:3cad:9d4e:9ea6/128"},
		PeerKey:    "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
		Endpoint:   "engage.cloudflareclient.com:2408",
		Reserved:   []int{35, 74, 190},
		Since:      "2026-12-22T13:50:00Z",
	}
}

// writeWarp puts a WARP device into the live directory of the test.
func writeWarp(t *testing.T, paths *appdir.Paths) {
	t.Helper()
	if err := testWarp().Save(paths.Warp); err != nil {
		t.Fatal(err)
	}
}

func pinned(t *testing.T, paths *appdir.Paths) {
	t.Helper()
	os.WriteFile(paths.Pin, []byte(`{"tag":"sova-eu-28","history":{}}`), 0o600)
}

// warpPaths is the medium.com case: the domain is asked for beyond the list,
// directly it is dead, and every server of the subscription gets a block
// page. What the WARP tunnel answers is the test's business.
func warpPaths(t *testing.T) *appdir.Paths {
	t.Helper()
	useRestrictedURL(t)
	paths := livePaths(t, manualHosts, journal("medium.example.com", 5))
	os.WriteFile(paths.Servers, []byte(twoServers), 0o600)
	pinned(t, paths)
	writeWarp(t, paths)
	return paths
}

func stamp(ago time.Duration) string {
	return time.Now().Add(-ago).UTC().Format(time.RFC3339)
}

func TestRunFlipsToWarpWhenNoServerAnswers(t *testing.T) {
	// Класс medium.com: напрямую домен мёртв, перебор пуст — а через WARP
	// сайт отвечает. Домен переворачивается сразу и закрепляется за WARP:
	// его правило идёт перед hosts-правилом, как всякое закрепление.
	paths := warpPaths(t)
	vpn := fakeRouter(t, http.StatusForbidden)
	tunnel := fakeRouter(t, http.StatusOK)

	var calls int
	out, _, err := run(t, paths, seams{proxy: vpn, liveProxy: vpn, warpProxy: tunnel, apply: countApply(&calls, false)}, false)
	if err != nil || calls != 1 {
		t.Fatalf("err = %v, Apply вызван %d раз; out:\n%s", err, calls, out)
	}
	if want := "vpn-sense: medium.example.com: через WARP 200 — переворачиваю и закрепляю за WARP\n"; !strings.Contains(out, want) {
		t.Errorf("stdout = %q, want %q", out, want)
	}
	if hosts := read(t, paths.Hosts); !strings.Contains(hosts, "medium.example.com # с ") {
		t.Errorf("домен не попал в секцию hosts:\n%s", hosts)
	}
	pins, _ := domainpin.Load(paths.DomainPins)
	if e := pins.Domains["medium.example.com"]; e == nil || e.Tag != "warp" || e.Identity != "" || e.Fails != 0 {
		t.Errorf("пин не за WARP: %+v", e)
	}
	st, _ := Load(paths.Sense)
	if e := st.Domains["medium.example.com"]; !e.Flipped || e.Warped == "" {
		t.Errorf("state не записал ни флипа, ни часа WARP: %+v", e)
	}
}

func TestWarpChallengeCountsOnlyThroughTheTunnel(t *testing.T) {
	// Через сервер подписки челлендж — не ответ: браузер пользователя
	// увидел бы тот же «Verify you are human». Через WARP — ответ: там
	// браузер проходит сайт без челленджа, проба же видит только его.
	useRestrictedURL(t)
	paths := livePaths(t, manualHosts, journal("medium.example.com", 5))
	os.WriteFile(paths.Servers, []byte(twoServers), 0o600)
	pinned(t, paths)
	var calls int
	out, _, err := run(t, paths, seams{proxy: challengeRouter(t), apply: countApply(&calls, false)}, false)
	if err != nil || calls != 0 {
		t.Fatalf("err = %v, Apply вызван %d раз; out:\n%s", err, calls, out)
	}
	if want := "vpn-sense: medium.example.com: через VPN ответа нет (status 403), вывода нет\n"; !strings.Contains(out, want) || strings.Contains(out, "WARP") {
		t.Errorf("stdout = %q, want %q and nothing about WARP", out, want)
	}

	paths = warpPaths(t)
	tunnel := challengeRouter(t)
	out, _, err = run(t, paths, seams{proxy: fakeRouter(t, http.StatusForbidden), warpProxy: tunnel, apply: countApply(&calls, false)}, false)
	if err != nil || calls != 1 {
		t.Fatalf("err = %v, Apply вызван %d раз; out:\n%s", err, calls, out)
	}
	if want := "vpn-sense: medium.example.com: через WARP челленджем Cloudflare, не блок — браузер его проходит — переворачиваю и закрепляю за WARP\n"; !strings.Contains(out, want) {
		t.Errorf("stdout = %q, want %q", out, want)
	}
	pins, _ := domainpin.Load(paths.DomainPins)
	if e := pins.Domains["medium.example.com"]; e == nil || e.Tag != "warp" {
		t.Errorf("пин не за WARP: %+v", e)
	}
}

func TestWarpIsAskedOnlyWhileThereIsATunnel(t *testing.T) {
	// Туннелю нужен закреплённый сервер: на балансере его нет в конфиге, и
	// WARP не спрашивают, даже с устройством на диске.
	paths := warpPaths(t)
	os.Remove(paths.Pin)
	var asked atomic.Int32
	tunnel := countingRouter(t, http.StatusOK, &asked)
	var calls int
	out, _, err := run(t, paths, seams{proxy: fakeRouter(t, http.StatusForbidden), warpProxy: tunnel, apply: countApply(&calls, false)}, false)
	if err != nil || asked.Load() != 0 || calls != 0 || strings.Contains(out, "WARP") {
		t.Fatalf("спрошено %d, Apply %d, err = %v; out:\n%s", asked.Load(), calls, err, out)
	}
	if strings.Contains(read(t, paths.Hosts), "medium.example.com") {
		t.Error("домен перевернулся без туннеля")
	}

	// Молчавший туннель — тоже вердикт: домен ждёт, как после пустого
	// перебора, прежде чем спросить снова.
	paths = warpPaths(t)
	silent := countingRouter(t, http.StatusForbidden, &asked)
	out, _, err = run(t, paths, seams{proxy: fakeRouter(t, http.StatusForbidden), warpProxy: silent, apply: countApply(&calls, false)}, false)
	if err != nil || calls != 0 || asked.Load() != 1 {
		t.Fatalf("err = %v, Apply вызван %d раз; out:\n%s", err, calls, out)
	}
	if want := "vpn-sense: medium.example.com: через WARP ответа нет (status 403)\n"; !strings.Contains(out, want) {
		t.Errorf("stdout = %q, want %q", out, want)
	}
	st, _ := Load(paths.Sense)
	if e := st.Domains["medium.example.com"]; e.Flipped || e.Warped == "" {
		t.Errorf("state: %+v, want no flip and the WARP clock set", e)
	}
	if strings.Contains(read(t, paths.Hosts), "medium.example.com") {
		t.Error("домен перевернулся на блок-странице туннеля")
	}
}

func TestRunRegistersWarp(t *testing.T) {
	// --warp-register: устройство регистрируется, сохраняется, конфиг
	// собирается с туннелем, а домены, о которых VPN молчал, проверяются
	// заново — их молчание и ждало нового выхода.
	useRestrictedURL(t)
	paths := livePaths(t, manualHosts, journal("medium.example.com", 5))
	os.WriteFile(paths.Servers, []byte(twoServers), 0o600)
	pinned(t, paths)
	st := empty()
	e := st.entry("medium.example.com")
	e.Verdict, e.Last, e.Shopped = verdictSilent, stamp(time.Hour), stamp(time.Hour)
	if err := st.Save(paths.Sense); err != nil {
		t.Fatal(err)
	}
	vpn := fakeRouter(t, http.StatusForbidden)
	tunnel := fakeRouter(t, http.StatusOK)
	registrations := 0
	register := func(context.Context, string) (*warp.Profile, error) {
		registrations++
		return testWarp(), nil
	}
	var applies int
	seam := seams{proxy: vpn, liveProxy: vpn, warpProxy: tunnel, registerWarp: register, register: true, stale: true, apply: countApply(&applies, false)}
	out, _, err := run(t, paths, seam, false)
	if err != nil {
		t.Fatal(err)
	}
	// Три Apply: устаревший конфиг, конфиг с туннелем, затем флип домена.
	if registrations != 1 || applies != 3 {
		t.Fatalf("регистраций %d, Apply %d\n%s", registrations, applies, out)
	}
	loaded, err := warp.Load(paths.Warp)
	if err != nil || loaded == nil || loaded.PrivateKey != testWarp().PrivateKey {
		t.Errorf("warp.json = %v, %v", loaded, err)
	}
	if info, err := os.Stat(paths.Warp); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("warp.json mode = %v, want 0600", info.Mode().Perm())
	}
	for _, want := range []string{
		"vpn-sense: устройство WARP зарегистрировано, профиль сохранён в warp.json\n",
		"vpn-sense: выход через WARP появился — 1 доменов без ответа через VPN проверяю заново\n",
		"vpn-sense: medium.example.com: через WARP 200 — переворачиваю и закрепляю за WARP\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout = %q, want %q", out, want)
		}
	}
	if !strings.Contains(read(t, paths.Hosts), "medium.example.com # с ") {
		t.Error("домен, ждавший нового выхода, не перевернулся")
	}

	// Конфиг в порядке — регистрация не перезапускает роутер.
	seam.stale = false
	if out, _, err = run(t, paths, seam, false); err != nil || registrations != 2 || applies != 3 {
		t.Errorf("повторная регистрация: %d регистраций, %d Apply, err = %v\n%s", registrations, applies, err, out)
	}
	// Репетиция не регистрирует ничего.
	if out, _, err = run(t, paths, seam, true); err != nil || registrations != 2 || applies != 3 ||
		!strings.Contains(out, "vpn-sense: --dry-run: зарегистрировал бы устройство WARP, сохранил бы warp.json и применил бы конфиг\n") {
		t.Errorf("--dry-run: %d регистраций, %d Apply, err = %v\n%s", registrations, applies, err, out)
	}
}

func TestRunRegistersWarpWithoutAPinnedServer(t *testing.T) {
	// На балансере устройство регистрируется и сохраняется — а конфиг не
	// меняется: туннелю пока не на чем ехать, и роутер не перезапускают.
	useRestrictedURL(t)
	paths := livePaths(t, manualHosts, journal("medium.example.com", 5))
	os.WriteFile(paths.Servers, []byte(twoServers), 0o600)
	var asked atomic.Int32
	var applies int
	out, _, err := run(t, paths, seams{
		proxy: fakeRouter(t, http.StatusForbidden), warpProxy: countingRouter(t, http.StatusOK, &asked),
		registerWarp: func(context.Context, string) (*warp.Profile, error) { return testWarp(), nil },
		register:     true, apply: countApply(&applies, false),
	}, false)
	if err != nil || applies != 0 || asked.Load() != 0 {
		t.Fatalf("Apply %d, спрошено %d, err = %v\n%s", applies, asked.Load(), err, out)
	}
	if want := "vpn-sense: сервер не закреплён — туннель WARP строится, когда vpn-select закрепит сервер\n"; !strings.Contains(out, want) {
		t.Errorf("stdout = %q, want %q", out, want)
	}
	if _, err := warp.Load(paths.Warp); err != nil {
		t.Errorf("warp.json: %v", err)
	}
}

func TestRunReportsAFailedRegistration(t *testing.T) {
	// Отказ Cloudflare — ошибка такта: ничего не сохранено, WARP не
	// спрашивают, тишина доменов не тронута.
	useRestrictedURL(t)
	paths := livePaths(t, manualHosts, journal("medium.example.com", 5))
	os.WriteFile(paths.Servers, []byte(twoServers), 0o600)
	pinned(t, paths)
	refused := errors.New("cloudflare answered 403 to the registration")
	out, _, err := run(t, paths, seams{
		proxy: fakeRouter(t, http.StatusForbidden), warpProxy: fakeRouter(t, http.StatusOK),
		registerWarp: func(context.Context, string) (*warp.Profile, error) { return nil, refused }, register: true,
	}, false)
	if !errors.Is(err, refused) || !strings.Contains(err.Error(), "регистрация устройства WARP не удалась") {
		t.Errorf("err = %v, want the refusal wrapped", err)
	}
	if strings.Contains(out, "WARP 200") || strings.Contains(read(t, paths.Hosts), "medium.example.com") {
		t.Errorf("the tick went on after the refusal:\n%s", out)
	}
	if p, _ := warp.Load(paths.Warp); p != nil {
		t.Errorf("warp.json остался после отказа: %+v", p)
	}
}

// pinnedPaths is a live directory with netflix.com pinned as pinsJSON says
// and a server pinned globally; a device turns the WARP tunnel on.
func pinnedPaths(t *testing.T, pinsJSON string, device bool) *appdir.Paths {
	t.Helper()
	useRestrictedURL(t)
	paths := livePaths(t, pinnedHosts, "")
	os.WriteFile(paths.Servers, []byte(twoServers), 0o600)
	pinned(t, paths)
	if device {
		writeWarp(t, paths)
	}
	os.WriteFile(paths.DomainPins, []byte(fmt.Sprintf(`{"domains":{"netflix.com":%s}}`, pinsJSON)), 0o600)
	return paths
}

func TestMaintainKeepsAWarpPinOnAChallenge(t *testing.T) {
	// Закрепление за WARP проверяется обычным входом — и челлендж там
	// считается ответом. Без туннеля в конфиге проверка пропускается: домен
	// едет через общий таргет, и неудача списывалась бы не на тот путь.
	checked := stamp(26 * time.Hour)
	onWarp := fmt.Sprintf(`{"tag":"warp","since":%q,"checked":%q}`, checked, checked)
	paths := pinnedPaths(t, onWarp, true)
	var calls int
	out, _, err := run(t, paths, seams{proxy: fakeRouter(t, http.StatusForbidden), liveProxy: challengeRouter(t), warpProxy: fakeRouter(t, http.StatusOK), apply: countApply(&calls, false)}, false)
	if err != nil || calls != 0 {
		t.Fatalf("err = %v, Apply %d\n%s", err, calls, out)
	}
	pins, _ := domainpin.Load(paths.DomainPins)
	if e := pins.Domains["netflix.com"]; e.Fails != 0 || e.Checked == checked || e.Tag != "warp" {
		t.Errorf("челлендж не засчитан проверкой: %+v", e)
	}

	var asked atomic.Int32
	paths = pinnedPaths(t, onWarp, false)
	out, _, err = run(t, paths, seams{proxy: fakeRouter(t, http.StatusForbidden), liveProxy: countingRouter(t, http.StatusForbidden, &asked), apply: countApply(&calls, false)}, false)
	if err != nil || asked.Load() != 0 {
		t.Fatalf("спрошено %d раз без туннеля, err = %v", asked.Load(), err)
	}
	if !strings.Contains(out, "vpn-sense: netflix.com: туннеля WARP сейчас нет, закрепление не проверяется\n") {
		t.Errorf("stdout = %q", out)
	}
	pins, _ = domainpin.Load(paths.DomainPins)
	if e := pins.Domains["netflix.com"]; e.Fails != 0 || e.Checked != checked {
		t.Errorf("без туннеля пин тронут: %+v", e)
	}
}

func TestMaintainMovesAFailingPinToWarp(t *testing.T) {
	// Сервер домена умер, глобальный таргет не отвечает, перебор пуст —
	// остаётся WARP: домен перекладывается за него за один тик.
	paths := pinnedPaths(t, fmt.Sprintf(`{"tag":"sova-md","since":%q,"checked":%q,"fails":1}`, stamp(26*time.Hour), stamp(40*time.Minute)), true)
	vpn := fakeRouter(t, http.StatusForbidden)
	sweeps := 0
	var calls int
	out, _, err := run(t, paths, seams{proxy: vpn, liveProxy: vpn, warpProxy: fakeRouter(t, http.StatusOK),
		sweep: func(string, string, string) (string, error) { sweeps++; return "", nil }, apply: countApply(&calls, false)}, false)
	if err != nil || sweeps != 1 || calls != 1 {
		t.Fatalf("err = %v, переборов %d, Apply %d\n%s", err, sweeps, calls, out)
	}
	pins, _ := domainpin.Load(paths.DomainPins)
	if e := pins.Domains["netflix.com"]; e == nil || e.Tag != "warp" || e.Fails != 0 {
		t.Errorf("пин не переложился за WARP: %+v", e)
	}
	if !strings.Contains(out, "vpn-sense: netflix.com: ни один сервер не отвечает, через WARP 200 — закрепляю за WARP\n") {
		t.Errorf("нет сообщения о перекладке: %s", out)
	}

	// Пин уже за WARP, и туннель молчит: перекладывать некуда, пин остаётся.
	paths = pinnedPaths(t, fmt.Sprintf(`{"tag":"warp","since":%q,"checked":%q,"fails":1}`, stamp(26*time.Hour), stamp(40*time.Minute)), true)
	var asked atomic.Int32
	out, _, err = run(t, paths, seams{proxy: vpn, liveProxy: vpn, warpProxy: countingRouter(t, http.StatusForbidden, &asked),
		sweep: func(string, string, string) (string, error) { sweeps++; return "", nil }, apply: countApply(&calls, false)}, false)
	if err != nil || asked.Load() != 0 || calls != 1 {
		t.Fatalf("за WARP туннель спрошен %d раз, Apply %d, err = %v\n%s", asked.Load(), calls, err, out)
	}
	if !strings.Contains(out, "закрепление за warp остаётся\n") {
		t.Errorf("stdout = %q", out)
	}
}
