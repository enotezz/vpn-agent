package plugin

import (
	"bytes"
	"strings"
	"testing"

	"vpn-agent/internal/config"
)

// liveSettings points the settings at an empty live directory: the default
// files, not the machine's own.
func liveSettings(t *testing.T) {
	t.Helper()
	t.Setenv("VPN_SLICE_HOME", "")
	t.Setenv("HOME", t.TempDir())
}

func TestConfigListsEveryValueAsTOML(t *testing.T) {
	liveSettings(t)
	var buf bytes.Buffer
	if err := printConfig(&buf, ""); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		"\nagents.select.label = \"com.enotezz.vpn-slice-select\"\n",
		"\nports.front_http = 10800\n",
		"\nagents.order = [\"router\", \"front\", \"subupdate\", \"select\", \"sense\"]\n",
		"\ninstall.name = \"vpn-slice\"\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("config without a key misses %q:\n%s", strings.TrimSpace(want), out)
		}
	}
	// A derived value follows an override, and every line is `key = value`.
	t.Cleanup(config.Override("install.namespace = \"com.example\""))
	buf.Reset()
	if err := printConfig(&buf, ""); err != nil {
		t.Fatal(err)
	}
	if out = buf.String(); !strings.Contains(out, "\nagents.select.label = \"com.example.vpn-slice-select\"\n") {
		t.Errorf("the label did not follow the namespace:\n%s", out)
	}
	for i, line := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
		if key, _, ok := strings.Cut(line, " = "); !ok || key == "" || strings.Contains(key, " ") {
			t.Errorf("line %d is not `key = value`: %q", i+1, line)
		}
	}
}

func TestConfigPrintsOneValue(t *testing.T) {
	liveSettings(t)
	for _, tc := range []struct {
		key, want string
	}{
		{"install.name", "vpn-slice\n"},
		{"agents.subupdate.interval", "21600\n"}, // 6 h, in whole seconds
		{"router.up_pause", "0\n"},               // half a second: whole seconds only
		{"agents.order", "router\nfront\nsubupdate\nselect\nsense\n"},
	} {
		var buf bytes.Buffer
		if err := printConfig(&buf, tc.key); err != nil {
			t.Fatalf("config %s: %v", tc.key, err)
		}
		if got := buf.String(); got != tc.want {
			t.Errorf("config %s = %q, want %q", tc.key, got, tc.want)
		}
	}
}

func TestConfigOfAnUnknownKeyIsAnError(t *testing.T) {
	liveSettings(t)
	var buf bytes.Buffer
	err := printConfig(&buf, "router.no_such_key")
	if err == nil || !strings.Contains(err.Error(), "router.no_such_key") {
		t.Errorf("an unknown key = %v, want an error naming it", err)
	}
	if buf.Len() != 0 {
		t.Errorf("an unknown key printed %q", buf.String())
	}
}
