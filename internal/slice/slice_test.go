package slice

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/router"
)

type calls struct {
	test, restart int
}

// stub replaces every external effect of Apply: the xray lookup, validation,
// the launchd restart and the port wait.
func stub(t *testing.T, reject error, up bool) *calls {
	t.Helper()
	c := &calls{}
	findXray = func() (string, error) { return "/fake/xray", nil }
	xrayTest = func(_, _ string) (string, error) {
		c.test++
		if reject != nil {
			return "xray: boom\nline 2\nline 3\nline 4\nline 5\nline 6", reject
		}
		return "", nil
	}
	xrayRestart = func(string) error { c.restart++; return nil }
	xrayWaitUp = func() bool { return up }
	t.Cleanup(func() {
		findXray, xrayTest, xrayRestart, xrayWaitUp = router.FindXray, router.Test, router.Restart, router.WaitUp
	})
	return c
}

func setup(t *testing.T, hostsText, pinned string) *appdir.Paths {
	t.Helper()
	t.Setenv("VPN_SLICE_HOME", t.TempDir())
	paths, err := appdir.New()
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(paths.Hosts, []byte(hostsText), 0o644)
	os.WriteFile(paths.Servers, []byte(`[{"tag":"sova-de"},{"tag":"sova-nl"}]`), 0o600)
	if pinned != "" {
		os.WriteFile(paths.Pin, []byte(`{"tag":"`+pinned+`","history":{}}`), 0o600)
	}
	return paths
}

func run(t *testing.T, paths *appdir.Paths, o Options) (out, errOut string, err error) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	err = Apply(paths, o, &stdout, &stderr)
	return stdout.String(), stderr.String(), err
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func read(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestApplyReplacesConfigAndRestarts(t *testing.T) {
	c := stub(t, nil, true)
	paths := setup(t, "# hosts\ntypesafe.ai\n", "")

	out, _, err := run(t, paths, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if want := "vpn-slice: router up on 10800/10801 (1 entries)\n"; out != want {
		t.Errorf("stdout = %q, want %q", out, want)
	}
	if c.test != 1 || c.restart != 1 {
		t.Errorf("xray test ran %d times, restart %d times; want 1 and 1", c.test, c.restart)
	}
	if exists(paths.Candidate) {
		t.Error("candidate left behind")
	}
	if cfg := read(t, paths.Config); !strings.Contains(cfg, `"balancerTag": "sova-bal"`) || !strings.Contains(cfg, `"domain:typesafe.ai"`) {
		t.Errorf("live config lacks the hosts rule and the balancer:\n%s", cfg)
	}
	if info, _ := os.Stat(paths.Config); info.Mode().Perm() != 0o600 {
		t.Errorf("live config mode = %v, want 0600: it carries credentials", info.Mode().Perm())
	}
}

func TestApplyDryRunLeavesLiveConfigAlone(t *testing.T) {
	c := stub(t, nil, true)
	paths := setup(t, "typesafe.ai\n", "")

	out, _, err := run(t, paths, Options{DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "vpn-slice: config valid (1 entries, target sova-bal), candidate left at "+paths.Candidate) {
		t.Errorf("stdout = %q", out)
	}
	if exists(paths.Config) || !exists(paths.Candidate) || c.restart != 0 {
		t.Error("dry run touched the live config or the router")
	}
}

func TestApplyKeepsServiceWhenXrayRejects(t *testing.T) {
	c := stub(t, errors.New("xray run -test failed"), true)
	paths := setup(t, "typesafe.ai\n", "")
	os.WriteFile(paths.Config, []byte("live"), 0o600)

	_, errOut, err := run(t, paths, Options{})
	if err == nil {
		t.Fatal("Apply succeeded although xray rejected the config")
	}
	want := "vpn-slice: generated config is invalid, service left untouched\nline 2\nline 3\nline 4\nline 5\nline 6\n"
	if errOut != want {
		t.Errorf("stderr = %q, want %q", errOut, want)
	}
	if exists(paths.Candidate) || c.restart != 0 || read(t, paths.Config) != "live" {
		t.Error("a rejected config touched the service")
	}
}

func TestApplyReportsRouterThatDidNotComeUp(t *testing.T) {
	c := stub(t, nil, false)
	paths := setup(t, "typesafe.ai\n", "")

	out, errOut, err := run(t, paths, Options{})
	if err == nil || err.Error() != "router did not come up" {
		t.Fatalf("err = %v, want router did not come up", err)
	}
	if want := "vpn-slice: router did not come up, see " + paths.Log + "\n"; errOut != want || out != "" {
		t.Errorf("stdout = %q, stderr = %q", out, errOut)
	}
	if c.restart != 1 || !exists(paths.Config) {
		t.Error("the restart did not happen with the new config in place")
	}
}

func TestApplyRoutesToPinnedServer(t *testing.T) {
	stub(t, nil, true)
	paths := setup(t, "typesafe.ai\n", "sova-nl")

	if _, _, err := run(t, paths, Options{DryRun: true}); err != nil {
		t.Fatal(err)
	}
	cfg := read(t, paths.Candidate)
	if !strings.Contains(cfg, `"outboundTag": "sova-nl"`) || strings.Contains(cfg, `"observatory"`) {
		t.Errorf("pinned config does not route to sova-nl alone:\n%s", cfg)
	}
}

func TestApplyIgnoresStalePin(t *testing.T) {
	stub(t, nil, true)
	paths := setup(t, "typesafe.ai\n", "sova-gone")

	_, errOut, err := run(t, paths, Options{DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if want := "vpn-slice: закреплённый сервер sova-gone исчез из списка, сервер выбирает leastPing\n"; errOut != want {
		t.Errorf("stderr = %q, want %q", errOut, want)
	}
	if cfg := read(t, paths.Candidate); !strings.Contains(cfg, `"balancerTag": "sova-bal"`) {
		t.Error("a stale pin did not fall back to the balancer")
	}
}

func TestApplyRoutesPinnedDomainToItsServer(t *testing.T) {
	// domain-pins.json уточняет hosts-правило: netflix.com едет через
	// закреплённый сервер, остальной список — через общий таргет.
	stub(t, nil, true)
	paths := setup(t, "netflix.com\ntypesafe.ai\n", "sova-de")
	os.WriteFile(paths.DomainPins, []byte(`{"domains":{"netflix.com":{"tag":"sova-nl","since":"2026-12-22T00:00:00Z"}}}`), 0o644)

	if _, _, err := run(t, paths, Options{DryRun: true}); err != nil {
		t.Fatal(err)
	}
	cfg := read(t, paths.Candidate)
	if !strings.Contains(cfg, `"outboundTag": "sova-nl"`) {
		t.Errorf("конфиг без правила закреплённого домена:\n%s", cfg)
	}
	// "domain:netflix.com" впервые встречается в правиле пина, hosts-правило
	// идёт вторым: порядок в файле и есть порядок правил.
	pinRule := strings.Index(cfg, "domain:netflix.com")
	hostsRule := strings.Index(cfg, "domain:typesafe.ai")
	if pinRule < 0 || hostsRule < 0 || pinRule > hostsRule {
		t.Errorf("правило пина должно идти раньше hosts-правила (pin %d, hosts %d)", pinRule, hostsRule)
	}
}

func TestApplyDropsPinsWithVanishedServers(t *testing.T) {
	// Тег из подписки исчез — закрепление откатывается к общему таргету,
	// как устаревший selected.json.
	stub(t, nil, true)
	paths := setup(t, "netflix.com\n", "")
	os.WriteFile(paths.DomainPins, []byte(`{"domains":{"netflix.com":{"tag":"sova-gone"}}}`), 0o644)

	_, errOut, err := run(t, paths, Options{DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if want := "vpn-slice: сервер sova-gone домена netflix.com исчез из списка, домен идёт через общий таргет\n"; errOut != want {
		t.Errorf("stderr = %q, want %q", errOut, want)
	}
	cfg := read(t, paths.Candidate)
	if strings.Contains(cfg, "sova-gone") {
		t.Errorf("исчезнувший тег попал в конфиг:\n%s", cfg)
	}
}

func TestApplyToleratesBrokenPins(t *testing.T) {
	stub(t, nil, true)
	paths := setup(t, "netflix.com\n", "")
	os.WriteFile(paths.DomainPins, []byte("{oops"), 0o644)

	_, errOut, err := run(t, paths, Options{DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(errOut, "домены идут через общий таргет") {
		t.Errorf("stderr = %q", errOut)
	}
}

func TestApplyRejectsBadHosts(t *testing.T) {
	c := stub(t, nil, true)
	paths := setup(t, "https://bad.entry\n", "")

	_, _, err := run(t, paths, Options{})
	if err == nil || !strings.HasPrefix(err.Error(), "bad IP entry: https://bad.entry") {
		t.Fatalf("err = %v", err)
	}
	if c.test != 0 || exists(paths.Candidate) {
		t.Error("an invalid hosts list reached xray")
	}
}

func TestApplyNeedsServers(t *testing.T) {
	stub(t, nil, true)
	paths := setup(t, "typesafe.ai\n", "")
	os.Remove(paths.Servers)

	_, _, err := run(t, paths, Options{})
	if err == nil || !strings.HasPrefix(err.Error(), "cannot read "+paths.Servers) {
		t.Fatalf("err = %v", err)
	}
}

func TestTail(t *testing.T) {
	if got := tail("", 5); got != nil {
		t.Errorf("tail(\"\") = %q, want nil", got)
	}
	if got := tail("a\nb\nc\nd\ne\nf\n", 2); len(got) != 2 || got[0] != "e" || got[1] != "f" {
		t.Errorf("tail = %q, want [e f]", got)
	}
}
