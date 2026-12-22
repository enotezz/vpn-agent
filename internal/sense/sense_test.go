package sense

import (
	"bytes"
	"fmt"
	"io"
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
		Dir:   dir,
		Hosts: filepath.Join(dir, "hosts"),
		Log:   filepath.Join(dir, "slice.log"),
		Watch: filepath.Join(dir, "watch"),
		Sense: filepath.Join(dir, "sense-state.json"),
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
	if _, err := probeAll(Options{Proxy: flaky.URL}, st, cands, time.Now(), &out, &out); err != nil {
		t.Fatal(err)
	}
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
	flips, err := probeAll(Options{Proxy: proxy}, st, cands, time.Now(), &out, &out)
	if err != nil {
		t.Fatal(err)
	}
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
	if _, err := probeAll(Options{Proxy: blockedProxy}, st2, cands2, time.Now(), &out, &out); err != nil {
		t.Fatal(err)
	}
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
