package domainpin

import (
	"os"
	"testing"
	"time"

	"vpn-agent/internal/outbound"
)

func TestPinsLoadMissingIsEmpty(t *testing.T) {
	pins, err := Load("/no/such/dir/domain-pins.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(pins.Domains) != 0 || pins.Domains == nil {
		t.Errorf("нет файла, а пины есть: %v", pins.Domains)
	}
}

func TestPinsLoadCorruptIsError(t *testing.T) {
	path := t.TempDir() + "/domain-pins.json"
	os.WriteFile(path, []byte("{oops"), 0o600)
	if _, err := Load(path); err == nil {
		t.Error("битый файл должен быть ошибкой")
	}
}

func TestPinsLoadDropsNullEntries(t *testing.T) {
	// {"x": null} carried nothing, and crashed the maintenance that walked
	// into it: Load drops it.
	path := t.TempDir() + "/domain-pins.json"
	os.WriteFile(path, []byte(`{"domains":{"x":null,"netflix.com":{"tag":"sova-a"}}}`), 0o600)
	pins, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(pins.Domains) != 1 || pins.Domains["netflix.com"] == nil || len(pins.Sorted()) != 1 {
		t.Errorf("Load = %+v, want the null entry gone", pins.Domains)
	}
}

func TestPinsSaveRoundTripAndMode(t *testing.T) {
	path := t.TempDir() + "/domain-pins.json"
	now := time.Now()
	pins := &Pins{Domains: map[string]*Pin{}}
	pins.Pin("netflix.com", "sova-us", "https://www.netflix.com/browse", "identity-us", now)
	if err := pins.Save(path); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("права %v, хочется 0600: закрепление несёт URL, который владелец не показывал бы соседям", info.Mode().Perm())
	}
	got, err := Load(path)
	if err != nil {
		t.Fatalf("перечитывание сломалось: %v", err)
	}
	e := got.Domains["netflix.com"]
	if e == nil || e.Tag != "sova-us" || e.URL != "https://www.netflix.com/browse" || e.Identity != "identity-us" || e.Since == "" || e.Checked == "" {
		t.Errorf("round trip = %+v", e)
	}
	// An existing 0644 file is narrowed on the next save.
	os.Chmod(path, 0o644)
	if err := got.Save(path); err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
		t.Errorf("права %v после перезаписи, хочется 0600", info.Mode().Perm())
	}
}

func TestPinResetsHistory(t *testing.T) {
	now := time.Now()
	pins := &Pins{Domains: map[string]*Pin{}}
	pins.Pin("netflix.com", "sova-a", "", "", now)
	pins.Verified("netflix.com", now.Add(time.Minute), false)
	if pins.Domains["netflix.com"].Fails != 1 {
		t.Fatalf("неудача не посчитана: %+v", pins.Domains["netflix.com"])
	}
	pins.Pin("netflix.com", "sova-b", "https://www.netflix.com/", "identity-b", now.Add(2*time.Minute))
	e := pins.Domains["netflix.com"]
	if e.Tag != "sova-b" || e.Fails != 0 || e.URL != "https://www.netflix.com/" || e.Identity != "identity-b" {
		t.Errorf("перекладка не сбросила историю: %+v", e)
	}
}

func TestPinsDueClocks(t *testing.T) {
	now := time.Now()
	pins := &Pins{Domains: map[string]*Pin{}}
	uri := ""
	pins.Pin("clean.example", "sova-a", uri, "", now.Add(-13*time.Hour))
	if !pins.Due("clean.example", now) {
		t.Error("чистый пин старше 12 ч должен быть просрочен")
	}
	pins.Pin("fresh.example", "sova-a", uri, "", now.Add(-time.Hour))
	if pins.Due("fresh.example", now) {
		t.Error("свежий пин не должен проверяться")
	}
	// После неудачи часы ускоряются: повтор через полчаса, не через 12 ч.
	pins.Pin("failed.example", "sova-a", uri, "", now.Add(-time.Hour))
	pins.Verified("failed.example", now.Add(-40*time.Minute), false)
	if !pins.Due("failed.example", now) {
		t.Error("неудача старше 30 мин должна быть просрочена")
	}
	pins.Verified("failed.example", now.Add(-10*time.Minute), false)
	if pins.Due("failed.example", now) {
		t.Error("недавняя неудача ещё ждёт")
	}
	// Успех возвращает длинные часы.
	pins.Verified("failed.example", now.Add(-time.Minute), true)
	if pins.Due("failed.example", now) {
		t.Error("успешная проверка не должна быть просрочена сразу")
	}
	// Метка в будущем (прыгнули часы) не откладывает проверку на сутки.
	pins.Pin("clockskew.example", "sova-a", uri, "", now.Add(24*time.Hour))
	if !pins.Due("clockskew.example", now) {
		t.Error("пин, «проверенный» в будущем, должен быть просрочен сейчас")
	}
	if pins.Due("absent.example", now) {
		t.Error("нет пина — нет и проверки")
	}
}

func TestPinsRecentlySwept(t *testing.T) {
	now := time.Now()
	pins := &Pins{Domains: map[string]*Pin{}}
	pins.Pin("a.example", "sova-a", "", "", now)
	if pins.RecentlySwept("a.example", now, time.Hour) {
		t.Error("без перебора кулдауна нет")
	}
	pins.Swept("a.example", now.Add(-2*time.Minute))
	if !pins.RecentlySwept("a.example", now, time.Hour) || pins.RecentlySwept("a.example", now, time.Minute) {
		t.Error("кулдаун не по возрасту последнего перебора")
	}
	pins.Swept("a.example", now.Add(time.Hour)) // будущая метка: не держит
	if pins.RecentlySwept("a.example", now, time.Hour) {
		t.Error("перебор «в будущем» держит кулдаун")
	}
	if pins.RecentlySwept("absent.example", now, time.Hour) {
		t.Error("нет пина — нет и кулдауна")
	}
}

func TestPinTarget(t *testing.T) {
	root := func(host string) string { return "https://" + host + "/" }
	e := &Pin{URL: "https://cdn.example/artifact.bin"}
	if e.Target("cdn.example", root) != e.URL {
		t.Error("a recorded URL is the target")
	}
	if (&Pin{}).Target("x.example", root) != "https://x.example/" {
		t.Error("without a URL the root function decides")
	}
}

func TestPinsMapSortedAndRouted(t *testing.T) {
	now := time.Now()
	servers := []outbound.Server{
		{"tag": "sova-a", "protocol": "vless", "id": "a"},
		{"tag": "sova-b", "protocol": "vless", "id": "b"},
	}
	a := outbound.Identity(servers[0])
	pins := &Pins{}
	pins.Pin("b.example", "sova-a", "", a, now)
	pins.Pin("a.example", "sova-b", "", "", now)
	pins.Pin("renumbered.example", "sova-a", "", "somebody-else", now)
	pins.Pin("medium.example", "warp", "", "", now)
	pins.Domains["empty.example"] = &Pin{}
	got := pins.Map()
	if len(got) != 4 || got["b.example"] != "sova-a" || got["a.example"] != "sova-b" {
		t.Errorf("Map = %v", got)
	}
	if sorted := pins.Sorted(); len(sorted) != 5 || sorted[0] != "a.example" {
		t.Errorf("Sorted = %v", sorted)
	}
	rules, dropped := pins.Routed(servers)
	// WARP — не сервер списка: пин остаётся, есть туннель или нет.
	if len(rules) != 3 || rules["b.example"] != "sova-a" || rules["a.example"] != "sova-b" || rules["medium.example"] != "warp" ||
		len(dropped) != 1 || dropped[0] != "renumbered.example" {
		t.Errorf("Routed = %v, dropped %v; want the renumbered tag dropped, the identity-less and the WARP pins kept", rules, dropped)
	}
}
