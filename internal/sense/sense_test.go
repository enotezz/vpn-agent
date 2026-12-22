package sense

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"vpn-agent/internal/appdir"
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

// livePaths wires a throwaway live directory: hosts, journal, state, watch.
func livePaths(t *testing.T, hostsText, journalText string) *appdir.Paths {
	t.Helper()
	dir := t.TempDir()
	if hostsText != "" {
		if err := os.WriteFile(filepath.Join(dir, "hosts"), []byte(hostsText), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if journalText != "" {
		if err := os.WriteFile(filepath.Join(dir, "slice.log"), []byte(journalText), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return &appdir.Paths{
		Dir:        dir,
		Hosts:      filepath.Join(dir, "hosts"),
		Log:        filepath.Join(dir, "slice.log"),
		Watch:      filepath.Join(dir, "watch"),
		Sense:      filepath.Join(dir, "sense-state.json"),
		DomainPins: filepath.Join(dir, "domain-pins.json"),
		Servers:    filepath.Join(dir, "server.json"),
		Pin:        filepath.Join(dir, "selected.json"),
	}
}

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
			return fmt.Errorf("xray rejected the config")
		}
		return nil
	}
}

func TestRunFlipsAfterThreeTicks(t *testing.T) {
	// direct к restrictedURL отказан, роутер-заглушка отвечает 200: классическое
	// «ограничен» без реальной сети.
	paths := livePaths(t, manualPart, journal("target.invalid", 5))
	proxy := fakeRouter(t, http.StatusOK)
	useRestrictedURL(t)

	var calls int
	var out bytes.Buffer
	for range 3 {
		out.Reset()
		err := Run(paths, Options{Proxy: proxy, Apply: countApply(&calls, false)}, &out, &out)
		if err != nil {
			t.Fatal(err)
		}
		if calls > 1 {
			t.Fatalf("Apply должен вызваться только после третьего тика, вызван %d", calls)
		}
	}
	if calls != 1 {
		t.Fatalf("Apply вызван %d раз, хочется ровно 1, последний вывод: %s", calls, out.String())
	}
	hostsText := read(t, paths.Hosts)
	if !strings.Contains(hostsText, autoMarker) || !strings.Contains(hostsText, "target.invalid # с ") {
		t.Errorf("hosts без новой записи:\n%s", hostsText)
	}
	st, err := Load(paths.Sense)
	if err != nil {
		t.Fatal(err)
	}
	if e := st.Domains["target.invalid"]; e == nil || !e.Flipped || e.Ticks != 0 {
		t.Fatalf("state после flip: %+v", e)
	}

	// Перевёрнутый домен — больше не кандидат: Apply не дёргается.
	out.Reset()
	if err := Run(paths, Options{Proxy: proxy, Apply: countApply(&calls, false)}, &out, &out); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Errorf("перевёрнутый домен снова дошёл до Apply (%d вызовов)", calls)
	}
	if !strings.Contains(out.String(), "кандидатов нет") {
		t.Errorf("хочется «кандидатов нет», печаталось: %s", out.String())
	}
}

func TestRunRollbackOnRejectedConfig(t *testing.T) {
	paths := livePaths(t, manualPart, journal("target.invalid", 5))
	proxy := fakeRouter(t, http.StatusOK)
	useRestrictedURL(t)

	var calls int
	var err error
	for range 3 {
		err = Run(paths, Options{Proxy: proxy, Apply: countApply(&calls, true)}, io.Discard, io.Discard)
	}
	if err == nil {
		t.Fatal("отклонённый конфиг должен быть ошибкой")
	}
	// hosts откачен к ручной части, state помнит тики и снова готов
	// перевернуть на следующем ограниченном тике.
	if got := read(t, paths.Hosts); strings.Contains(got, autoMarker) {
		t.Errorf("hosts не откачен:\n%s", got)
	}
	st, err := Load(paths.Sense)
	if err != nil {
		t.Fatal(err)
	}
	// Прогон с отклонённым конфигом возвращается до Save: на диске остаются
	// тики двух прошлых прогонов, следующий ограниченный тик снова даст flip.
	if e := st.Domains["target.invalid"]; e == nil || e.Flipped || e.Ticks != RestrictedTicks-1 {
		t.Errorf("state после отката: %+v", e)
	}
}

func TestRunDryRunWritesNothing(t *testing.T) {
	paths := livePaths(t, manualPart, journal("target.invalid", 5))
	proxy := fakeRouter(t, http.StatusOK)
	useRestrictedURL(t)

	// --dry-run не копит тики между прогонами: сеем два, один прогон — третий.
	st := empty()
	st.entry("target.invalid").Ticks = 2
	if err := st.Save(paths.Sense); err != nil {
		t.Fatal(err)
	}

	var calls int
	var out bytes.Buffer
	out.Reset()
	if err := Run(paths, Options{DryRun: true, Proxy: proxy, Apply: countApply(&calls, false)}, &out, &out); err != nil {
		t.Fatal(err)
	}
	if calls != 0 {
		t.Errorf("--dry-run дошёл до Apply (%d вызовов)", calls)
	}
	// state остался как был: dry-run не пишет ни засеянные тики, ни flip.
	st, err := Load(paths.Sense)
	if err != nil {
		t.Fatal(err)
	}
	if e := st.Domains["target.invalid"]; e == nil || e.Ticks != 2 || e.Flipped {
		t.Errorf("--dry-run изменил state: %+v", e)
	}
	if got := read(t, paths.Hosts); strings.Contains(got, autoMarker) {
		t.Errorf("--dry-run изменил hosts:\n%s", got)
	}
	if !strings.Contains(out.String(), "записал бы target.invalid в hosts") {
		t.Errorf("--dry-run не отчитался о будущем flip: %s", out.String())
	}
}

func TestRunSilentRouterSkipsDomain(t *testing.T) {
	paths := livePaths(t, manualPart, journal("target.invalid", 5))
	proxy := fakeRouter(t, http.StatusBadGateway)

	var out bytes.Buffer
	if err := Run(paths, Options{Proxy: proxy}, &out, &out); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "ограничен") {
		t.Errorf("без ответа роутера вердикта быть не должно: %s", out.String())
	}
	st, err := Load(paths.Sense)
	if err != nil {
		t.Fatal(err)
	}
	if e := st.Domains["target.invalid"]; e == nil || e.Verdict != verdictTimeout || e.Ticks != 0 {
		t.Errorf("тихий тик не должен копить счётчик: %+v", e)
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

	paths := livePaths(t, manualPart, journal("ok.invalid", 4))
	proxy := fakeRouter(t, http.StatusOK)

	st := empty()
	st.entry("ok.invalid").Ticks = 2 // две прошлые неудачи direct
	if err := st.Save(paths.Sense); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	if err := Run(paths, Options{Proxy: proxy}, &out, &out); err != nil {
		t.Fatal(err)
	}
	st, err := Load(paths.Sense)
	if err != nil {
		t.Fatal(err)
	}
	if e := st.Domains["ok.invalid"]; e == nil || e.Ticks != 0 || e.Verdict != verdictOK {
		t.Errorf("direct ответил, счётчик должен сброситься: %+v", e)
	}
	if strings.Contains(out.String(), "ограничен") {
		t.Errorf("живой direct не должен считаться ограничением: %s", out.String())
	}
}

func TestRunSecondFlipKeepsEarlierDomains(t *testing.T) {
	// Регрессия P0: fresh считается против ручной части, а не против всего
	// файла — иначе второй флип вытирает первый домен из секции.
	paths := livePaths(t, manualPart, journal("b.invalid", 5))
	proxy := fakeRouter(t, http.StatusOK)
	useRestrictedURL(t)

	st := empty()
	ae := st.entry("a.invalid")
	ae.Flipped, ae.Since = true, "2026-12-20T00:00:00Z"
	if err := st.Save(paths.Sense); err != nil {
		t.Fatal(err)
	}
	section := manualPart + autoMarker + "\n# Домены, добавленные vpn-sense: напрямую не отвечали, через роутер отвечали.\n# Чтобы вернуть домен на прямой доступ, удалите его здесь и из sense-state.json.\na.invalid # с 2026-12-20\n"
	if err := os.WriteFile(paths.Hosts, []byte(section), 0o644); err != nil {
		t.Fatal(err)
	}

	var calls int
	for range 3 {
		if err := Run(paths, Options{Proxy: proxy, Apply: countApply(&calls, false)}, io.Discard, io.Discard); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 1 {
		t.Fatalf("Apply вызван %d раз, хочется 1", calls)
	}
	hostsText := read(t, paths.Hosts)
	if !strings.Contains(hostsText, "a.invalid # с 2026-12-20") {
		t.Errorf("первый флип вытерт из секции:\n%s", hostsText)
	}
	if !strings.Contains(hostsText, "b.invalid # с ") {
		t.Errorf("второй домен не добавлен:\n%s", hostsText)
	}
}

func TestWatchCappedAndDeduped(t *testing.T) {
	// Вариант в другом регистре — первым: за лимитом он уже не рассматривается.
	watch := []candidate{{host: "WWW.EXAMPLE.com.", hits: -1}}
	for i := range 15 {
		watch = append(watch, candidate{host: fmt.Sprintf("d%d.example", i), hits: -1})
	}
	journal := map[string]int{"www.example.com": 9}

	got := candidates(nil, watch, journal, empty(), 3, time.Now())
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
	journal := map[string]int{"bad!host": 9, "ok.example": 3}
	got := candidates(nil, nil, journal, empty(), 10, time.Now())
	if len(got) != 1 || got[0].host != "ok.example" {
		t.Errorf("мусорный хост должен отсеиваться на входе: %+v", got)
	}
}

func TestCandidatesDropSubdomainsOfFlipped(t *testing.T) {
	// Регрессия: после флипа instagram.com журнал продолжал предлагать
	// www.instagram.com — секция разрасталась дублями www.*.
	st := empty()
	fe := st.entry("instagram.com")
	fe.Flipped, fe.Since = true, "2026-12-22T00:00:00Z"

	got := candidates(nil, nil, map[string]int{"www.instagram.com": 9}, st, 10, time.Now())
	if len(got) != 0 {
		t.Errorf("поддомен перевернутого домена не должен быть кандидатом: %+v", got)
	}
}

func TestProbeRetriesOnceOnTransportError(t *testing.T) {
	// Netflix-подобные шилды роняют часть рукопожатий с датацентровых IP:
	// первый обрыв не должен превращать тик в тихий, если повтор отвечает.
	var n int
	flaky := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n++
		if n%2 == 1 {
			panic(http.ErrAbortHandler) // транспортная ошибка у клиента
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer flaky.Close()

	cands := []candidate{{host: "cdn.invalid", url: "http://127.0.0.1:1/closed", hits: -1}}
	st := empty()
	var out bytes.Buffer
	probeAll(Options{Proxy: flaky.URL}, st, cands, time.Now(), nil, &out, &out)
	if n < 2 {
		t.Fatalf("повторной VPN-пробы не было, запросов: %d", n)
	}
	e := st.Domains["cdn.invalid"]
	if e == nil || e.Verdict != verdictRestricted || e.Ticks != 1 {
		t.Errorf("обрыв должен был повториться и дать ограниченный тик: %+v", e)
	}
	if !strings.Contains(out.String(), "ограничен") {
		t.Errorf("вердикт не в выводе: %s", out.String())
	}
}

func TestSilentHostsYieldProbeBudget(t *testing.T) {
	// Регрессия: тихий вердикт (нет ответа по обеим пробам) не имел
	// кулдауна — телеметрия и API-гейты с корнем 400/404 занимали все слоты
	// каждый прогон и голодали новые домены из журнала.
	now := time.Now()
	st := empty()
	q := st.entry("quiet.invalid")
	q.Verdict, q.Last = verdictSilent, now.Add(-time.Minute).UTC().Format(time.RFC3339)

	// Тихий на кулдауне — не кандидат.
	journal := map[string]int{"quiet.invalid": 99, "fresh.invalid": 3}
	got := candidates(nil, nil, journal, st, 10, now)
	if len(got) != 1 || got[0].host != "fresh.invalid" {
		t.Errorf("тихий домен должен уступать слот: %+v", got)
	}

	// Кулдаун вышел — возвращается.
	got = candidates(nil, nil, journal, st, 10, now.Add(7*time.Hour))
	var found bool
	for _, c := range got {
		if c.host == "quiet.invalid" {
			found = true
		}
	}
	if !found {
		t.Errorf("после кулдауна тихий домен снова кандидат: %+v", got)
	}

	// Таймаут — другой вердикт и другой, короткий кулдаун: обрывы шилдов
	// проходя́т на следующей попытке, флип не должен ждать полдня.
	tm := st.entry("flaky.invalid")
	tm.Verdict, tm.Last = verdictTimeout, now.Add(-time.Minute).UTC().Format(time.RFC3339)
	journal["flaky.invalid"] = 5
	got = candidates(nil, nil, journal, st, 10, now)
	for _, c := range got {
		if c.host == "flaky.invalid" {
			t.Error("таймаут на кулдауне не должен быть кандидатом")
		}
	}
	got = candidates(nil, nil, journal, st, 10, now.Add(31*time.Minute))
	found = false
	for _, c := range got {
		if c.host == "flaky.invalid" {
			found = true
		}
	}
	if !found {
		t.Errorf("через полчаса таймаут снова кандидат: %+v", got)
	}
}

func TestReadWatchURLs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "watch")
	os.WriteFile(path, []byte(strings.Join([]string{
		"# коммент",
		"https://dl.stencil.so/path/artifact.bin",
		"plain.example",
		"ftp://nope.example/f", // не http(s)
		"https://bad!host.example/f",
		"https://1.2.3.4/f", // IP-хост
	}, "\n")), 0o600)
	watch, skipped, err := readWatch(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(watch) != 2 {
		t.Fatalf("watch: %+v, хочется 2 кандидата", watch)
	}
	urlC := watch[0].host == "dl.stencil.so" && watch[0].url == "https://dl.stencil.so/path/artifact.bin"
	if !urlC || watch[1].host != "plain.example" || watch[1].url != "" {
		t.Errorf("кандидаты watch: %+v", watch)
	}
	if len(skipped) != 3 {
		t.Errorf("пропущено %d, хочется 3: %v", len(skipped), skipped)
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
	cands := []candidate{{host: "cdn.invalid", url: origin.URL + "/artifact.bin", hits: -1}}

	// Прошлые ограниченные тики по этому URL; живой direct сбрасывает счётчик.
	st := empty()
	st.entry("cdn.invalid").Ticks = 2
	var out bytes.Buffer
	flips, _ := probeAll(Options{Proxy: proxy}, st, cands, time.Now(), nil, &out, &out)
	if len(flips) != 0 {
		t.Errorf("живой direct по URL не должен давать флип: %v", flips)
	}
	if e := st.Domains["cdn.invalid"]; e.Ticks != 0 || e.Verdict != verdictOK {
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
	st2.entry("cdn.invalid").Ticks = 1
	cands2 := []candidate{{host: "cdn.invalid", url: blocked.URL + "/artifact.bin", hits: -1}}
	out.Reset()
	probeAll(Options{Proxy: blockedProxy}, st2, cands2, time.Now(), nil, &out, &out)
	if e := st2.Domains["cdn.invalid"]; e.Ticks != 1 || e.Verdict != verdictSilent {
		t.Errorf("403 на обоих путях — нет вывода, а не тик: %+v", e)
	}
}

func TestReadWatch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "watch")
	os.WriteFile(path, []byte("# коммент\nOK.Example.com\n1.2.3.4\nbad entry!\n*.sub.example\n"), 0o600)
	watch, skipped, err := readWatch(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(watch) != 2 || watch[0].host != "ok.example.com" || watch[1].host != "sub.example" {
		t.Errorf("watch: %+v", watch)
	}
	if watch[0].url != "" || watch[1].url != "" {
		t.Errorf("домены без URL: %+v", watch)
	}
	if len(skipped) != 2 {
		t.Errorf("пропущено %d, хочется 2: %v", len(skipped), skipped)
	}
	// Отсутствующий файл — не ошибка: watch необязателен.
	watch, skipped, err = readWatch(filepath.Join(t.TempDir(), "absent"))
	if err != nil || watch != nil || skipped != nil {
		t.Errorf("нет файла: %v %v %v", watch, skipped, err)
	}
}

func TestRunMissingHostsIsError(t *testing.T) {
	paths := livePaths(t, "", "")
	if err := Run(paths, Options{}, io.Discard, io.Discard); err == nil {
		t.Error("нет hosts — Run должен вернуть ошибку")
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
	oldTimeout := probeTimeout
	probeTimeout = 300 * time.Millisecond
	t.Cleanup(func() { probeTimeout = oldTimeout })

	paths := livePaths(t, manualPart, journal("linear.app", 5))
	proxy := fakeRouter(t, http.StatusOK)

	// Два прошлых ограниченных тика — этот добивает.
	st := empty()
	st.entry("linear.app").Ticks = 2
	if err := st.Save(paths.Sense); err != nil {
		t.Fatal(err)
	}

	var calls int
	var out bytes.Buffer
	if err := Run(paths, Options{Proxy: proxy, Apply: countApply(&calls, false)}, &out, &out); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("Apply вызван %d раз: %s", calls, out.String())
	}
	if got := read(t, paths.Hosts); !strings.Contains(got, "linear.app # с ") {
		t.Errorf("hosts без новой записи:\n%s", got)
	}
	if !strings.Contains(out.String(), "передача встала") || !strings.Contains(out.String(), "ограничен") {
		t.Errorf("нет вердикта о душёной передаче: %s", out.String())
	}
}

func TestRunPinsFreshFlipsToGlobalTarget(t *testing.T) {
	// Sticky exits: флип закрепляет домен за глобальным таргетом — тем
	// сервером, что только что ответил пробе. Один сайт — один адрес.
	paths := livePaths(t, manualPart, journal("target.invalid", 5))
	proxy := fakeRouter(t, http.StatusOK)
	useRestrictedURL(t)
	os.WriteFile(paths.Servers, []byte(`[{"tag":"sova-eu-28"},{"tag":"sova-md"}]`), 0o600)
	os.WriteFile(paths.Pin, []byte(`{"tag":"sova-eu-28","history":{}}`), 0o600)

	// Два прошлых ограниченных тика — этот добивает и закрепляет.
	st := empty()
	st.entry("target.invalid").Ticks = 2
	if err := st.Save(paths.Sense); err != nil {
		t.Fatal(err)
	}

	var calls int
	var out bytes.Buffer
	if err := Run(paths, Options{Proxy: proxy, Apply: countApply(&calls, false)}, &out, &out); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("Apply вызван %d раз: %s", calls, out.String())
	}
	pins := read(t, paths.DomainPins)
	if !strings.Contains(pins, `"target.invalid"`) || !strings.Contains(pins, `"sova-eu-28"`) {
		t.Errorf("флип не закрепился за глобальный таргет:\n%s", pins)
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

	paths := livePaths(t, manualPart, "")
	okProxy := fakeRouter(t, http.StatusOK)
	deadPin := fakeRouter(t, http.StatusForbidden)
	os.WriteFile(paths.Servers, []byte(`[{"tag":"sova-eu-28"},{"tag":"sova-md"}]`), 0o600)
	os.WriteFile(paths.Pin, []byte(`{"tag":"sova-eu-28","history":{}}`), 0o600)
	checked := time.Now().Add(-40 * time.Minute).UTC().Format(time.RFC3339)
	os.WriteFile(paths.DomainPins, []byte(fmt.Sprintf(`{"domains":{"netflix.com":{"tag":"sova-nl","since":"2026-12-21T00:00:00Z","checked":%q,"fails":1}}}`, checked)), 0o644)

	sweeps := 0
	sweep := func(string, string, string) (string, error) {
		sweeps++
		return "", nil
	}
	var calls int
	var out bytes.Buffer
	if err := Run(paths, Options{Proxy: okProxy, LiveProxy: deadPin, Sweep: sweep, Apply: countApply(&calls, false)}, &out, &out); err != nil {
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
	if !strings.Contains(out.String(), "перекладываю с sova-nl") {
		t.Errorf("нет сообщения о перекладке: %s", out.String())
	}
}

func TestRunForcesPinCheckOnGlobalChange(t *testing.T) {
	// Смена глобального пина — все закрепления к проверке на этом тике,
	// свежий checked не помеха: сайты должны переехать за тик.
	paths := livePaths(t, manualPart, "")
	proxy := fakeRouter(t, http.StatusOK)
	os.WriteFile(paths.Servers, []byte(`[{"tag":"sova-eu-28"},{"tag":"sova-md"}]`), 0o600)
	os.WriteFile(paths.Pin, []byte(`{"tag":"sova-eu-28","history":{}}`), 0o600)
	checked := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	os.WriteFile(paths.DomainPins, []byte(fmt.Sprintf(`{"domains":{"netflix.com":{"tag":"sova-eu-28","since":"2026-12-21T00:00:00Z","checked":%q}}}`, checked)), 0o644)
	st := empty()
	st.Global = "sova-old"
	if err := st.Save(paths.Sense); err != nil {
		t.Fatal(err)
	}

	var calls int
	if err := Run(paths, Options{Proxy: proxy, LiveProxy: proxy, Apply: countApply(&calls, false)}, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	if calls != 0 {
		t.Errorf("живой пин дошёл до Apply (%d вызовов)", calls)
	}
	pins := read(t, paths.DomainPins)
	if strings.Contains(pins, `"checked": "`+checked+`"`) {
		t.Errorf("проверка при смене глобального таргета не случилась:\n%s", pins)
	}
}

func TestRunShopsWhenRouterCannotServe(t *testing.T) {
	// Случай www.netflix.com: прямая сторона ограничена, таргет VPN сам не
	// отвечает (шилд скинул его exit) — перебор находит сервер, домен
	// переворачивается сразу и закрепляется за ответившим.
	paths := livePaths(t, manualPart, journal("www.netflix.com", 5))
	useRestrictedURL(t)

	sweeps := 0
	sweep := func(host, rawURL, current string) (string, error) {
		sweeps++
		if host != "www.netflix.com" || current != "" {
			t.Errorf("sweep(%q, %q, %q)", host, rawURL, current)
		}
		return "sova-us", nil
	}
	var calls int
	var out bytes.Buffer
	if err := Run(paths, Options{Proxy: "http://127.0.0.1:1", Sweep: sweep, Apply: countApply(&calls, false)}, &out, &out); err != nil {
		t.Fatal(err)
	}
	if sweeps != 1 {
		t.Errorf("перебор вызван %d раз", sweeps)
	}
	if calls != 1 {
		t.Fatalf("Apply вызван %d раз, хочется 1: %s", calls, out.String())
	}
	if got := read(t, paths.Hosts); !strings.Contains(got, "www.netflix.com # с ") {
		t.Errorf("hosts без новой записи:\n%s", got)
	}
	pins := read(t, paths.DomainPins)
	if !strings.Contains(pins, `"www.netflix.com"`) || !strings.Contains(pins, `"sova-us"`) {
		t.Errorf("domain-pins.json без закрепления:\n%s", pins)
	}
	st, err := Load(paths.Sense)
	if err != nil {
		t.Fatal(err)
	}
	if e := st.Domains["www.netflix.com"]; e == nil || !e.Flipped || e.Ticks != 0 {
		t.Errorf("state после shop-flip: %+v", e)
	}
	if !strings.Contains(out.String(), "переворачиваю и закрепляю") {
		t.Errorf("нет сообщения о закреплении: %s", out.String())
	}
}

func TestRunShopWithoutWinnerKeepsDomainQuiet(t *testing.T) {
	// Ни один сервер не ответил — флипа нет, тик тихий с коротким кулдауном.
	paths := livePaths(t, manualPart, journal("www.netflix.com", 5))
	useRestrictedURL(t)

	var calls int
	sweep := func(string, string, string) (string, error) { return "", nil }
	if err := Run(paths, Options{Proxy: "http://127.0.0.1:1", Sweep: sweep, Apply: countApply(&calls, false)}, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	if calls != 0 {
		t.Errorf("Apply вызван %d раз без победителя", calls)
	}
	st, err := Load(paths.Sense)
	if err != nil {
		t.Fatal(err)
	}
	if e := st.Domains["www.netflix.com"]; e == nil || e.Verdict != verdictTimeout || e.Ticks != 0 {
		t.Errorf("тихий тик после пустого перебора: %+v", e)
	}
	if _, err := os.Stat(paths.DomainPins); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("pins-файл создан без победителя: %v", err)
	}
}

func TestRunSweepErrorDisablesShopping(t *testing.T) {
	// Ошибка перебора выключает шопинг до конца тика: второй кандидат не
	// тратит вызов, оба остаются на тихом вердикте.
	paths := livePaths(t, manualPart, journal("a.invalid", 5)+"\n"+journal("b.invalid", 4))
	paths.Log = filepath.Join(paths.Dir, "slice.log")
	useRestrictedURL(t)

	sweeps := 0
	sweep := func(string, string, string) (string, error) {
		sweeps++
		return "", errors.New("xray сломался")
	}
	if err := Run(paths, Options{Proxy: "http://127.0.0.1:1", Sweep: sweep}, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	if sweeps != 1 {
		t.Errorf("перебор вызван %d раз, хочется 1: сломанный должен отключаться", sweeps)
	}
	st, err := Load(paths.Sense)
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"a.invalid", "b.invalid"} {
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

	paths := livePaths(t, manualPart, "")
	proxy := fakeRouter(t, http.StatusOK)
	os.WriteFile(paths.DomainPins, []byte(`{"domains":{"netflix.com":{"tag":"sova-nl","since":"2026-12-21T00:00:00Z","checked":"2026-12-21T00:00:00Z"}}}`), 0o644)

	var calls int
	var out bytes.Buffer
	if err := Run(paths, Options{Proxy: proxy, LiveProxy: proxy, Apply: countApply(&calls, false)}, &out, &out); err != nil {
		t.Fatal(err)
	}
	if calls != 0 {
		t.Errorf("Apply вызван %d раз при живом пине", calls)
	}
	pins := read(t, paths.DomainPins)
	// checked переезжает на сейчас, since остаётся датой закрепления.
	if strings.Contains(pins, `"checked": "2026-12-21T00:00:00Z"`) || strings.Contains(pins, `"fails"`) {
		t.Errorf("проверка не записалась:\n%s", pins)
	}
	if !strings.Contains(pins, "sova-nl") || !strings.Contains(pins, `"since": "2026-12-21T00:00:00Z"`) {
		t.Errorf("пин потерялся:\n%s", pins)
	}
}

func TestRunRepinsAfterTwoFailedVerifications(t *testing.T) {
	// Вторая неудача подряд — перебор: отвечает другой сервер, домен
	// перекладывается, конфиг пересобирается.
	paths := livePaths(t, manualPart, "")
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
		return "sova-us", nil
	}
	var calls int
	var out bytes.Buffer
	if err := Run(paths, Options{Proxy: proxy, LiveProxy: proxy, Sweep: sweep, Apply: countApply(&calls, false)}, &out, &out); err != nil {
		t.Fatal(err)
	}
	if sweeps != 1 {
		t.Errorf("перебор вызван %d раз", sweeps)
	}
	if calls != 1 {
		t.Errorf("перекладка без Apply (%d вызовов)", calls)
	}
	pins := read(t, paths.DomainPins)
	if !strings.Contains(pins, `"sova-us"`) || strings.Contains(pins, `"fails"`) {
		t.Errorf("пин не переложился:\n%s", pins)
	}
	if !strings.Contains(out.String(), "закрепляю sova-us") {
		t.Errorf("нет сообщения о перекладке: %s", out.String())
	}
}

func TestRunKeepsPinConfirmedBySweep(t *testing.T) {
	// Перебор подтвердил текущий сервер — пин остаётся, конфиг не дёргается:
	// переранжирование одинаковых серверов лишь перезапускало бы роутер.
	paths := livePaths(t, manualPart, "")
	proxy := fakeRouter(t, http.StatusForbidden)
	checked := time.Now().Add(-40 * time.Minute).UTC().Format(time.RFC3339)
	os.WriteFile(paths.DomainPins, []byte(fmt.Sprintf(`{"domains":{"netflix.com":{"tag":"sova-nl","since":"2026-12-21T00:00:00Z","checked":%q,"fails":1}}}`, checked)), 0o644)

	var calls int
	sweep := func(string, string, string) (string, error) { return "sova-nl", nil }
	if err := Run(paths, Options{Proxy: proxy, LiveProxy: proxy, Sweep: sweep, Apply: countApply(&calls, false)}, io.Discard, io.Discard); err != nil {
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
	paths := livePaths(t, manualPart, "")
	var hits atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer proxy.Close()
	checked := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	raw := fmt.Sprintf(`{"domains":{"netflix.com":{"tag":"sova-nl","since":"2026-12-21T00:00:00Z","checked":%q}}}`, checked)
	os.WriteFile(paths.DomainPins, []byte(raw), 0o644)

	if err := Run(paths, Options{Proxy: proxy.URL, LiveProxy: proxy.URL}, io.Discard, io.Discard); err != nil {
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
	paths := livePaths(t, manualPart, journal("www.netflix.com", 5))
	useRestrictedURL(t)

	var calls int
	sweep := func(string, string, string) (string, error) { return "sova-us", nil }
	if err := Run(paths, Options{Proxy: "http://127.0.0.1:1", Sweep: sweep, Apply: countApply(&calls, true)}, io.Discard, io.Discard); err == nil {
		t.Fatal("отклонённый конфиг должен быть ошибкой")
	}
	if _, err := os.Stat(paths.DomainPins); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("pins-файл не откатился: %v", err)
	}
	if got := read(t, paths.Hosts); strings.Contains(got, autoMarker) {
		t.Errorf("hosts не откачен:\n%s", got)
	}
}

func TestCandidatesOrderAndFilters(t *testing.T) {
	manual := []string{"covered.example"}
	journalCounts := map[string]int{
		"a.example": 5, "e.example": 4, "b.example": 3, "c.example": 2,
		"covered.example": 9, "loc.local": 9, "cool.example": 9,
	}
	watchC := []candidate{{host: "d.example", hits: -1}, {host: "a.example", hits: -1}}
	st := empty()
	fe := st.entry("b.example")
	fe.Flipped = true
	ce := st.entry("cool.example")
	ce.Ticks, ce.Verdict = 0, verdictOK
	ce.Last = time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)

	got := candidates(manual, watchC, journalCounts, st, 3, time.Now())
	var hosts []string
	for _, c := range got {
		hosts = append(hosts, c.host)
	}
	// watch первым, затем журнал по обращениям; покрытый, локальный,
	// перевёрнутый и охлаждённый домены не проходят.
	want := []string{"d.example", "a.example", "e.example"}
	if len(hosts) != len(want) {
		t.Fatalf("candidates = %v, хочется %v", hosts, want)
	}
	for i := range want {
		if hosts[i] != want[i] {
			t.Errorf("candidates[%d] = %s, хочется %s", i, hosts[i], want[i])
		}
	}
	if got[0].hits != -1 {
		t.Errorf("у watch-кандидата нет счётчика журнала, а не %d", got[0].hits)
	}
}
