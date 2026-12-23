package config

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// sandbox points the package at a live directory of its own, empty, and
// names it as a sandbox.
func sandbox(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("VPN_SLICE_HOME", dir)
	return dir
}

// stderr takes the error output of the test into a file and returns what
// was written to it since.
func stderr(t *testing.T) func() string {
	t.Helper()
	f, err := os.Create(filepath.Join(t.TempDir(), "stderr"))
	if err != nil {
		t.Fatal(err)
	}
	saved := os.Stderr
	os.Stderr = f
	t.Cleanup(func() { os.Stderr = saved; f.Close() })
	return func() string {
		data, _ := os.ReadFile(f.Name())
		return string(data)
	}
}

func write(t *testing.T, path, src string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestDefaults(t *testing.T) {
	dir := sandbox(t)
	s := Get()
	want := map[string]any{
		"install.namespace":          "com.enotezz",
		"install.name":               "vpn-slice",
		"install.env_home":           "VPN_SLICE_HOME",
		"agents.front.label":         "com.enotezz.vpn-slice-front",
		"agents.router.label":        "com.enotezz.vpn-slice",
		"agents.subupdate.interval":  6 * time.Hour,
		"agents.select.interval":     10 * time.Minute,
		"agents.subupdate.log":       "sub-update.log",
		"ports.front_http":           10800,
		"ports.front_socks":          10801,
		"ports.probe":                10802,
		"ports.router_http":          10810,
		"ports.router_socks":         10811,
		"sense.restricted_ticks":     3,
		"links.user_agent":           "Happ/4.8.3/266/darwin/arm64",
		"subscription.remark_skip":   `(?i)не поддерж|HWID`,
		"rtc.lan":                    []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "127.0.0.0/8", "224.0.0.0/4", "255.255.255.255"},
		"sense.shell_script_pattern": `(?is)<script\b[^>]*?\bsrc\s*=\s*["']([^"']+)["']`,
	}
	got := map[string]any{}
	Walk(s, func(key string, value any) { got[key] = value })
	for key, want := range want {
		if !reflect.DeepEqual(got[key], want) {
			t.Errorf("%s = %#v, want %#v", key, got[key], want)
		}
	}
	if s.Ports.API != 0 {
		t.Errorf("a sandbox without VPN_SLICE_ROUTER_API_PORT has API port %d, want none", s.Ports.API)
	}
	if dir == "" {
		t.Fatal("no sandbox")
	}
}

// A default that is zero is a key the files forgot: every leaf of the
// embedded settings carries a value, except what a daemon has no use for.
func TestNoDefaultIsZero(t *testing.T) {
	sandbox(t)
	zeroOK := map[string]bool{
		"agents.router.suffix": true, "agents.router.interval": true, // a daemon
		"agents.front.interval": true, // a daemon too
		"ports.api":             true, // a sandbox has an API exactly when it names one
	}
	var zero []string
	Walk(Get(), func(key string, value any) {
		if zeroOK[key] {
			return
		}
		switch v := value.(type) {
		case string:
			if v == "" {
				zero = append(zero, key)
			}
		case int:
			if v == 0 {
				zero = append(zero, key)
			}
		case int64:
			if v == 0 {
				zero = append(zero, key)
			}
		case time.Duration:
			if v == 0 {
				zero = append(zero, key)
			}
		case float64:
			if v == 0 {
				zero = append(zero, key)
			}
		case []string:
			if len(v) == 0 {
				zero = append(zero, key)
			}
		case map[string]string:
			if len(v) == 0 {
				zero = append(zero, key)
			}
		default:
			t.Errorf("%s: a %T the test does not know", key, value)
		}
	})
	if len(zero) > 0 {
		t.Errorf("defaults that are zero: %s", strings.Join(zero, ", "))
	}
}

// Every leaf of the embedded files is a value of the settings, and the
// settings carry nothing the files do not, the five derived labels aside.
func TestWalkCoversTheFiles(t *testing.T) {
	sandbox(t)
	var keys []string
	Walk(Get(), func(key string, _ any) { keys = append(keys, key) })
	walked := map[string]bool{}
	for _, key := range keys {
		walked[key] = true
	}
	var missing []string
	for _, key := range leaves(embedded()) {
		if !walked[key] {
			missing = append(missing, key)
		}
	}
	if len(missing) > 0 {
		t.Errorf("keys of the embedded files no value carries: %s", strings.Join(missing, ", "))
	}
	// What Walk carries beyond the files: the derived labels, and the fields
	// the files leave at zero: the daemons have no interval, the router no
	// suffix, and the router's ports follow the front's.
	var extra []string
	for _, key := range keys {
		if !slices.Contains(leaves(embedded()), key) && !strings.HasSuffix(key, ".label") {
			extra = append(extra, key)
		}
	}
	slices.Sort(extra)
	if want := []string{"agents.front.interval", "agents.router.interval", "agents.router.suffix", "ports.router_http", "ports.router_socks", "rtc.anchor"}; strings.Join(extra, ",") != strings.Join(want, ",") {
		t.Errorf("Walk carries %s beyond the files and the labels, want %v", strings.Join(extra, ", "), want)
	}
}

func TestOverlay(t *testing.T) {
	dir := sandbox(t)
	write(t, filepath.Join(dir, "config.toml"), strings.Join([]string{
		"# комментарий",
		"[ports]",
		"front_http = 20800",
		"[sense]",
		"restricted_ticks = 5",
		"[xray]",
		"sniff = [\"http\"]",
		"",
	}, "\n"))
	Get()
	for key, want := range map[string]any{
		"ports.front_http":       20800,
		"ports.router_http":      20810, // the front's port, the offset higher
		"ports.front_socks":      10801, // untouched by the overlay
		"ports.router_socks":     10811,
		"sense.restricted_ticks": 5,
		"sense.min_hits":         3, // the rest of the table stands
	} {
		if got := at(t, key); got != want {
			t.Errorf("%s = %#v, want %#v", key, got, want)
		}
	}
	if sniff := Get().Xray.Sniff; len(sniff) != 1 || sniff[0] != "http" {
		t.Errorf("an array is replaced whole: sniff = %v", sniff)
	}
}

func TestOverlayRefused(t *testing.T) {
	tests := map[string]string{
		"a syntax error":            "[ports\nfront_http = 20800",
		"an unknown key":            "[sense]\nrestricted_tick = 5",
		"a wrong type":              "[sense]\nrestricted_ticks = \"three\"",
		"a port out of range":       "[ports]\nfront_http = 70000",
		"a bad duration":            "[router]\nup_pause = \"soon\"",
		"a bad pattern":             "[sense]\njournal_pattern = 'accepted ('",
		"a variable naming no port": "[sandbox.env]\nnope = \"VPN_SLICE_NOPE\"",
		"an order naming no agent":  "[agents]\norder = [\"router\", \"ghost\"]",
		"the installer's table":     "[install]\nbin_dir = \"/tmp/x\"\n",
		"the commands' table":       "[commands]\nlaunchctl = \"/tmp/launchctl\"\n",
	}
	for name, src := range tests {
		t.Run(name, func(t *testing.T) {
			dir := sandbox(t)
			read := stderr(t)
			write(t, filepath.Join(dir, "config.toml"), src)
			s := Get()
			if s.Ports.FrontHTTP != 10800 || s.Sense.RestrictedTicks != 3 {
				t.Errorf("a config.toml that does not read is left in: %d, %d", s.Ports.FrontHTTP, s.Sense.RestrictedTicks)
			}
			if out := read(); !strings.Contains(out, "config.toml не читается, работаю на умолчаниях:") {
				t.Errorf("nothing said of the config.toml that was left out: %q", out)
			}
		})
	}
}

func TestSandboxEnvironment(t *testing.T) {
	sandbox(t)
	t.Setenv("VPN_SLICE_HTTP_PORT", "20800")
	t.Setenv("VPN_SLICE_ROUTER_API_PORT", "20803")
	t.Setenv("VPN_SLICE_PROBE_PORT", "not a port")
	Get()
	for key, want := range map[string]int{
		"ports.front_http":  20800,
		"ports.router_http": 20810, // follows the front's port when not named
		"ports.api":         20803, // a sandbox has an API exactly when it names one
		"ports.probe":       10802, // a value that is not a port is passed over
	} {
		if got := at(t, key); got != want {
			t.Errorf("%s = %#v, want %#v", key, got, want)
		}
	}
	t.Setenv("VPN_SLICE_ROUTER_SOCKS_PORT", "21811")
	if got := Get().Ports.RouterSocks; got != 21811 {
		t.Errorf("ports.router_socks = %d after the environment changed, want 21811", got)
	}
}

// The live installation reads $HOME/.config/vpn-slice and ignores the
// sandbox variables; its API port is the default's.
func TestLiveInstallation(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("VPN_SLICE_HOME", "")
	t.Setenv("VPN_SLICE_HTTP_PORT", "20800")
	dir, err := LiveDir()
	if err != nil || dir != filepath.Join(home, ".config", "vpn-slice") {
		t.Fatalf("LiveDir = %q, %v", dir, err)
	}
	if Sandbox() {
		t.Error("the live installation taken for a sandbox")
	}
	if _, ok := SandboxValue("VPN_SLICE_HTTP_PORT"); ok {
		t.Error("the live installation read a sandbox variable")
	}
	s := Get()
	if s.Ports.FrontHTTP != 10800 || s.Ports.API != 10803 {
		t.Errorf("live ports = %+v", s.Ports)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, "config.toml"), "[ports]\nfront_socks = 10811\n")
	if got := Get().Ports.FrontSocks; got != 10811 {
		t.Errorf("ports.front_socks = %d, want the 10811 of the live config.toml", got)
	}
}

// Get reads config.toml again when the file changed, by content or by time.
func TestReloadsWhenTheFileChanges(t *testing.T) {
	dir := sandbox(t)
	path := filepath.Join(dir, "config.toml")
	write(t, path, "[sense]\nrestricted_ticks = 4\n")
	if got := Get().Sense.RestrictedTicks; got != 4 {
		t.Fatalf("restricted_ticks = %d, want 4", got)
	}
	write(t, path, "[sense]\nrestricted_ticks = 5\n")
	if got := Get().Sense.RestrictedTicks; got != 5 {
		t.Errorf("restricted_ticks = %d after a rewrite, want 5", got)
	}
	// Same size, another time: an editor that rewrites in place.
	future := time.Now().Add(time.Hour)
	if err := os.Chtimes(path, future, future); err != nil {
		t.Fatal(err)
	}
	if got := Get().Sense.RestrictedTicks; got != 5 {
		t.Errorf("restricted_ticks = %d after a touch, want 5", got)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if got := Get().Sense.RestrictedTicks; got != 3 {
		t.Errorf("restricted_ticks = %d without config.toml, want the default 3", got)
	}
}

func TestOverride(t *testing.T) {
	dir := sandbox(t)
	write(t, filepath.Join(dir, "config.toml"), "[sense]\nrestricted_ticks = 5\n")
	restoreA := Override("[sense]\nrestricted_ticks = 7")
	if got := Get().Sense.RestrictedTicks; got != 7 {
		t.Fatalf("restricted_ticks = %d under an override, want 7", got)
	}
	restoreB := Override("[sense]\nrestricted_ticks = 9\n[ports]\nfront_http = 20999")
	if got := Get().Sense.RestrictedTicks; got != 9 {
		t.Errorf("restricted_ticks = %d under two overrides, want the last one's 9", got)
	}
	if got := Get().Ports.FrontHTTP; got != 20999 {
		t.Errorf("ports.front_http = %d under an override, want 20999", got)
	}
	if got := Get().Ports.RouterHTTP; got != 20999+10 {
		t.Errorf("ports.router_http = %d under an overridden front port, want %d", got, 20999+10)
	}
	restoreB()
	if got := Get().Sense.RestrictedTicks; got != 7 {
		t.Errorf("restricted_ticks = %d after the second override is gone, want 7", got)
	}
	restoreA()
	if got := Get().Sense.RestrictedTicks; got != 5 {
		t.Errorf("restricted_ticks = %d with the overrides gone, want the 5 of config.toml", got)
	}
}

func TestOverrideRefused(t *testing.T) {
	tests := map[string]string{
		"a syntax error":       "[sense\n",
		"an unknown key":       "[sense]\nrestricted_tick = 1",
		"a value out of range": "[ports]\nfront_http = 70000",
	}
	for name, src := range tests {
		t.Run(name, func(t *testing.T) {
			sandbox(t)
			defer func() {
				if recover() == nil {
					t.Errorf("Override(%q) went through", src)
				}
				// The refused override is still on the stack only if Override
				// returned; it panicked before, so nothing is left to take off.
			}()
			Override(src)
		})
	}
}

func TestLabels(t *testing.T) {
	sandbox(t)
	s := Get()
	for suffix, want := range map[string]string{"": "com.enotezz.vpn-slice", "front": "com.enotezz.vpn-slice-front", "sense": "com.enotezz.vpn-slice-sense"} {
		if got := s.Label(suffix); got != want {
			t.Errorf("Label(%q) = %q, want %q", suffix, got, want)
		}
	}
	if got := s.Anchor(); got != "com.apple/com.enotezz.vpn-slice-rtc" || s.RTC.Anchor != got {
		t.Errorf("Anchor = %q, RTC.Anchor = %q", got, s.RTC.Anchor)
	}
	if got := s.Agent("select").Label; got != "com.enotezz.vpn-slice-select" {
		t.Errorf("the select agent's label = %q", got)
	}
	restore := Override("install.namespace = \"com.other\"")
	if got := Get().Agent("front").Label; got != "com.other.vpn-slice-front" {
		t.Errorf("the front agent's label = %q under another namespace", got)
	}
	if got := Get().Anchor(); got != "com.apple/com.other.vpn-slice-rtc" {
		t.Errorf("Anchor = %q under another namespace", got)
	}
	restore()
}

func TestOrderedAgents(t *testing.T) {
	sandbox(t)
	s := Get()
	if strings.Join(s.Agents.Order, ",") != "router,front,subupdate,select,sense" {
		t.Errorf("agents.order = %v", s.Agents.Order)
	}
	for _, name := range s.Agents.Order {
		a := s.Agent(name)
		if a.Log == "" || a.Label == "" {
			t.Errorf("agent %s: log %q, label %q", name, a.Log, a.Label)
		}
	}
	if s.Agent("router").Interval != 0 || s.Agent("select").Interval == 0 {
		t.Errorf("the router is a daemon (interval %s) and select a timer (%s)", s.Agent("router").Interval, s.Agent("select").Interval)
	}
}

func TestWalkTypes(t *testing.T) {
	sandbox(t)
	typed := map[string]string{}
	Walk(Get(), func(key string, value any) {
		typed[key] = strings.ReplaceAll(time.Duration(0).String(), "0s", "") + typeOf(value)
	})
	for key, want := range map[string]string{"agents.select.interval": "time.Duration", "ports.front_http": "int", "pin.tcp_smoothing": "float64", "install.namespace": "string"} {
		if typed[key] != want {
			t.Errorf("%s holds a %s, want %s", key, typed[key], want)
		}
	}
}

func typeOf(v any) string {
	switch v.(type) {
	case time.Duration:
		return "time.Duration"
	case int:
		return "int"
	case int64:
		return "int64"
	case float64:
		return "float64"
	case string:
		return "string"
	case bool:
		return "bool"
	}
	return "other"
}

// leaves is every value of a document, by key.
func leaves(doc map[string]any) []string {
	var out []string
	var walk func(map[string]any, string)
	walk = func(table map[string]any, path string) {
		for name, value := range table {
			key := name
			if path != "" {
				key = path + "." + name
			}
			if sub, ok := value.(map[string]any); ok {
				walk(sub, key)
				continue
			}
			out = append(out, key)
		}
	}
	walk(doc, "")
	return out
}

func at(t *testing.T, key string) any {
	t.Helper()
	var got any
	Walk(Get(), func(k string, value any) {
		if k == key {
			got = value
		}
	})
	return got
}

func TestSandboxValue(t *testing.T) {
	t.Setenv("VPN_SLICE_HOME", "")
	t.Setenv("VPN_SLICE_JEV_URL", "http://127.0.0.1:1")
	if v, ok := SandboxValue("VPN_SLICE_JEV_URL"); ok || v != "" {
		t.Errorf("live directory took a sandbox setting: %q, %v", v, ok)
	}
	t.Setenv("VPN_SLICE_HOME", t.TempDir())
	if v, ok := SandboxValue("VPN_SLICE_JEV_URL"); !ok || v != "http://127.0.0.1:1" {
		t.Errorf("sandbox setting = %q, %v", v, ok)
	}
	if _, ok := SandboxValue("VPN_SLICE_NOT_SET"); ok {
		t.Error("an unset variable is not a setting")
	}
}
