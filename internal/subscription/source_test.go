package subscription

import (
	"bytes"
	"context"
	"os"
	"reflect"
	"strings"
	"testing"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/outbound"
	"vpn-agent/internal/plugin"
)

// fakeSource is a source of the test's: it answers a list of its own,
// fetched from nowhere, and says whether it rotates addresses.
type fakeSource struct {
	list    []byte
	rotates bool
	fetched int
}

func (s *fakeSource) Fetch(context.Context, *appdir.Paths) ([]byte, error) {
	s.fetched++
	return s.list, nil
}

func (s *fakeSource) Parse(data []byte) ([]outbound.Server, error) { return Parse(data) }

func (s *fakeSource) Rotates() bool { return s.rotates }

// updateWith runs Update with options of the test's own.
func updateWith(t *testing.T, h *harness, o Options) (out, errOut string, err error) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	err = Update(h.paths, o, &stdout, &stderr)
	return stdout.String(), stderr.String(), err
}

func TestUpdateUsesTheGivenSource(t *testing.T) {
	// The list comes from the source and nowhere else: no panel is asked,
	// and the file of its address may as well be gone.
	h := newHarness(t)
	os.Remove(h.paths.SubURL)
	src := &fakeSource{list: []byte(subscriptionBody("a.example")), rotates: true}
	o := h.options(false)
	o.Source = src

	out, errOut, err := updateWith(t, h, o)
	if err != nil {
		t.Fatalf("Update: %v\n%s%s", err, out, errOut)
	}
	if src.fetched != 1 || h.hits != 0 || out != "sub-update: список серверов обновлён и применён\n" {
		t.Errorf("fetched %d times, panel asked %d times, out = %q", src.fetched, h.hits, out)
	}
	servers, err := outbound.Load(h.paths.Servers)
	if err != nil || !reflect.DeepEqual(tags(servers), []string{"sova-de"}) {
		t.Errorf("server.json = %v, %v", tags(servers), err)
	}
}

func TestUpdateTakesTheSourceTheOwnerChose(t *testing.T) {
	// No source in the options: the plugin of the kind subscription the
	// owner turned on, SOVA where nothing was turned on.
	h := newHarness(t)
	os.Remove(h.paths.SubURL)
	chosen := &fakeSource{list: []byte(subscriptionBody("a.example")), rotates: true}
	t.Cleanup(plugin.Override(
		plugin.Manifest{Name: "subscription-sova", Kind: plugin.KindSource, Default: true, Impl: SOVA{}},
		plugin.Manifest{Name: "subscription-test", Kind: plugin.KindSource, Impl: chosen},
	))
	if err := plugin.SaveActive(h.paths, plugin.Active{Choices: map[string]string{string(plugin.KindSource): "subscription-test"}}); err != nil {
		t.Fatal(err)
	}
	// No source in the options: the registry decides.
	o := h.options(false)
	o.Source = nil
	out, errOut, err := updateWith(t, h, o)
	if err != nil || chosen.fetched != 1 {
		t.Fatalf("Update with the chosen source: err = %v, fetched %d times\n%s%s", err, chosen.fetched, out, errOut)
	}
	// Forgotten, SOVA is asked again — and says it has no address to ask.
	if err := plugin.SaveActive(h.paths, plugin.Active{}); err != nil {
		t.Fatal(err)
	}
	_, _, err = updateWith(t, h, o)
	if err == nil || !strings.Contains(err.Error(), h.paths.SubURL) {
		t.Errorf("without a choice SOVA was not asked: err = %v", err)
	}
}

func TestSourceForEmptyRegistryGivesSOVA(t *testing.T) {
	t.Cleanup(plugin.Override())
	if _, ok := SourceFor(appdir.At(t.TempDir()), nil).(SOVA); !ok {
		t.Fatal("SourceFor over an empty registry did not give SOVA")
	}
}

func TestSourceWithoutRotationAppliesAtOnce(t *testing.T) {
	// The same servers behind other addresses: a panel's rotation waits for
	// its weekly window; the owner's hand is a change like any other.
	h := newHarness(t)
	h.setCurrent(t, subscriptionBody("a.example"), 0)
	if verdict := VerdictOf(mustParse(t, subscriptionBody("a.example")), mustParse(t, subscriptionBody("b.example"))); verdict != Rotated {
		t.Fatalf("the fixture is no rotation: %v", verdict)
	}
	src := &fakeSource{list: []byte(subscriptionBody("b.example")), rotates: false}
	o := h.options(false)
	o.Source = src

	out, errOut, err := updateWith(t, h, o)
	if err != nil || out != "sub-update: список серверов обновлён и применён\n" {
		t.Fatalf("out = %q, err = %v; want the rotation applied at once\n%s", out, err, errOut)
	}
	// A source that does rotate still waits, as the panel always has.
	h = newHarness(t)
	h.setCurrent(t, subscriptionBody("a.example"), 0)
	src = &fakeSource{list: []byte(subscriptionBody("b.example")), rotates: true}
	o = h.options(false)
	o.Source = src
	if out, _, err := updateWith(t, h, o); err != nil || out != "sub-update: без изменений (в подписке только ротация адресов)\n" {
		t.Fatalf("out = %q, err = %v; want the rotation to wait", out, err)
	}
}
