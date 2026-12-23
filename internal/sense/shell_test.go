package sense

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"vpn-agent/internal/config"
	"vpn-agent/internal/domainpin"
	"vpn-agent/internal/probe"
)

// shell is a single-page app's root: a few hundred bytes that name the
// bundle which renders them, the way Vite writes index.html.
const shell = `<!doctype html>
<html lang="ru">
  <head>
    <meta charset="UTF-8" />
    <link rel="icon" type="image/svg+xml" href="/favicon.svg" />
    <script type="module" crossorigin src="/assets/index-abc.js"></script>
    <link rel="stylesheet" crossorigin href="/assets/index-abc.css">
  </head>
  <body>
    <div id="root"></div>
  </body>
</html>`

// bundle is the shell's entry script, as the shell names it.
const bundle = "/assets/index-abc.js"

// stalled is a transfer shaped by a shield: a burst goes through, then the
// body stops until the client gives up.
func stalled(w http.ResponseWriter, r *http.Request) {
	w.Write(make([]byte, 10*1024))
	w.(http.Flusher).Flush()
	<-r.Context().Done()
}

// useShellOrigin serves the shell at the probes' root and hands the bundle
// to bundleHandler; the probes run against it with a short timeout.
func useShellOrigin(t *testing.T, bundleHandler http.HandlerFunc) *httptest.Server {
	t.Helper()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Write([]byte(shell))
		case bundle:
			bundleHandler(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(origin.Close)
	old := probeURL
	probeURL = func(string) string { return origin.URL }
	t.Cleanup(func() { probeURL = old })
	t.Cleanup(config.Override("[sense]\nprobe_timeout = \"300ms\"\n"))
	return origin
}

func TestShellAsset(t *testing.T) {
	// The URL measured in place of a root that is a shell: the first
	// same-origin script, else a stylesheet; nothing on another origin,
	// nothing the path already refused or did not deliver.
	page := func(body string) probe.E2E {
		return probe.E2E{OK: true, Status: 200, Full: true, Bytes: len(body), Body: []byte(body)}
	}
	cases := []struct {
		name, root string
		page       probe.E2E
		want       string
	}{
		{"vite shell", "https://admin.example.com/", page(shell), "https://admin.example.com/assets/index-abc.js"},
		{"root without a slash", "https://admin.example.com", page(`<script src="assets/app.js"></script>`), "https://admin.example.com/assets/app.js"},
		{"a script on a CDN is skipped", "https://app.example.com/", page(`<script src="https://cdn.example.com/v.js"></script><script defer src='/static/main.js?v=2'></script>`), "https://app.example.com/static/main.js?v=2"},
		{"a protocol-relative CDN is another origin", "https://app.example.com/", page(`<script src="//cdn.example.com/v.js"></script><link rel="stylesheet" href="css/app.css">`), "https://app.example.com/css/app.css"},
		{"an icon is no stylesheet", "https://app.example.com/", page(`<link rel="icon" href="/favicon.svg">`), ""},
		{"everything on other origins", "https://app.example.com/", page(`<script src="https://cdn.example.com/v.js"></script><link rel="stylesheet" href="//cdn.example.com/a.css">`), ""},
		{"an empty src is not the root", "https://app.example.com/", page(`<script src=""></script>`), ""},
		{"a fragment is not a file", "https://app.example.com/", page(`<script src="#nowhere"></script>`), ""},
		{"a plain page", "https://app.example.com/", page(`<html><body>hello</body></html>`), ""},
		{"a page the path refused", "https://app.example.com/", probe.E2E{Status: 403, Full: true, Body: []byte(shell)}, ""},
		{"a page that stalled", "https://app.example.com/", probe.E2E{OK: true, Status: 200, Bytes: 16 * 1024}, ""},
		{"no page kept", "https://app.example.com/", probe.E2E{OK: true, Status: 200, Full: true}, ""},
	}
	for _, tc := range cases {
		if got := shellAsset(tc.root, tc.page); got != tc.want {
			t.Errorf("%s: shellAsset = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestRunFlipsAShellWhoseBundleStalls(t *testing.T) {
	// area51.realyapp.com класс: корень — оболочка в 461 байт, она проходит
	// под шилдом; бандл, который её рисует, напрямую встаёт после 10 КБ,
	// через роутер летит. Меряем бандл, им же и закрепляем.
	origin := useShellOrigin(t, stalled)
	paths := livePaths(t, manualHosts, journal("admin.example.com", 5))
	os.WriteFile(paths.Servers, []byte(twoServers), 0o600)
	os.WriteFile(paths.Pin, []byte(`{"tag":"sova-eu-28","history":{}}`), 0o600)
	proxy := fakeRouter(t, http.StatusOK) // через роутер всё отвечает

	// Два прошлых ограниченных тика — этот добивает.
	st := empty()
	st.entry("admin.example.com").Ticks = config.Get().Sense.RestrictedTicks - 1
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
	if got := read(t, paths.Hosts); !strings.Contains(got, "admin.example.com # с ") {
		t.Errorf("hosts без новой записи:\n%s", got)
	}
	for _, want := range []string{"корень — оболочка, меряю " + bundle, "передача встала", "ограничен"} {
		if !strings.Contains(out, want) {
			t.Errorf("в выводе нет %q: %s", want, out)
		}
	}
	pins, _ := domainpin.Load(paths.DomainPins)
	if e := pins.Domains["admin.example.com"]; e == nil || e.URL != origin.URL+bundle || e.Tag != "sova-eu-28" {
		t.Errorf("флип не закреплён на URL бандла: %+v", e)
	}
}

func TestShellWithAHealthyBundleStaysDirect(t *testing.T) {
	// Бандл напрямую доезжает — сайт работает: доступен, счётчик сброшен,
	// ни hosts, ни Apply не тронуты.
	var asked atomic.Int32
	useShellOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		w.Write([]byte("console.log('realy')"))
	})
	paths := livePaths(t, manualHosts, journal("admin.example.com", 5))
	os.WriteFile(paths.Servers, []byte(twoServers), 0o600)
	proxy := fakeRouter(t, http.StatusOK)

	st := empty()
	st.entry("admin.example.com").Ticks = config.Get().Sense.RestrictedTicks - 1
	if err := st.Save(paths.Sense); err != nil {
		t.Fatal(err)
	}

	var calls int
	out, _, err := run(t, paths, seams{proxy: proxy, apply: countApply(&calls, false)}, false)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 0 || strings.Contains(read(t, paths.Hosts), "admin.example.com") {
		t.Errorf("здоровый бандл, а Apply вызван %d раз; hosts:\n%s", calls, read(t, paths.Hosts))
	}
	if asked.Load() != 1 || !strings.Contains(out, "меряю "+bundle) || !strings.Contains(out, "доступен, счётчик сброшен") {
		t.Errorf("бандл спрошен %d раз; вывод: %s", asked.Load(), out)
	}
	if st, err = Load(paths.Sense); err != nil || st.entry("admin.example.com").Ticks != 0 {
		t.Errorf("счётчик не сброшен: %+v, %v", st.entry("admin.example.com"), err)
	}
}

func TestProbeAllSweepsTheBundleOfAShell(t *testing.T) {
	// Роутер за бандл не отвечает, напрямую он встал: перебор серверов идёт
	// по бандлу — это он должен поехать, — и флип несёт его URL.
	useShellOrigin(t, stalled)
	var swept string
	tk := newTestTick(t, seams{sweep: func(host, rawURL, current string) (string, error) {
		swept = rawURL
		return "sova-md", nil
	}})
	tk.pins = &domainpin.Pins{Domains: map[string]*domainpin.Pin{}}
	flips := tk.probeAll(empty(), []candidate{{host: "admin.example.com", hits: 5}})
	if len(flips) != 1 || flips[0].tag != "sova-md" || pathOf(swept) != bundle || flips[0].url != swept {
		t.Errorf("flips = %+v, перебор по %q: хочется флип с тегом перебора по бандлу", flips, swept)
	}
}
