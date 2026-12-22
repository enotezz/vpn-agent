package shop

import (
	"os"
	"testing"
	"time"
)

func TestPinsLoadMissingIsEmpty(t *testing.T) {
	pins, err := Load("/no/such/dir/domain-pins.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(pins.Domains) != 0 {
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

func TestPinsSaveMode0644(t *testing.T) {
	path := t.TempDir() + "/domain-pins.json"
	pins := &Pins{Domains: map[string]*Pin{}}
	pins.Pin("netflix.com", "sova-us", "https://www.netflix.com/", time.Now())
	if err := pins.Save(path); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Errorf("права %v, хочется 0644: в файле нет секретов", info.Mode().Perm())
	}
	if _, err := Load(path); err != nil {
		t.Fatalf("перечитывание сломалось: %v", err)
	}
}

func TestPinResetsHistory(t *testing.T) {
	now := time.Now()
	pins := &Pins{Domains: map[string]*Pin{}}
	pins.Pin("netflix.com", "sova-a", "", now)
	pins.Verified("netflix.com", now.Add(time.Minute), false)
	if pins.Domains["netflix.com"].Fails != 1 {
		t.Fatalf("неудача не посчитана: %+v", pins.Domains["netflix.com"])
	}
	pins.Pin("netflix.com", "sova-b", "https://www.netflix.com/", now.Add(2*time.Minute))
	e := pins.Domains["netflix.com"]
	if e.Tag != "sova-b" || e.Fails != 0 || e.URL != "https://www.netflix.com/" {
		t.Errorf("перекладка не сбросила историю: %+v", e)
	}
}

func TestPinsDueClocks(t *testing.T) {
	now := time.Now()
	pins := &Pins{Domains: map[string]*Pin{}}
	uri := ""
	pins.Pin("clean.example", "sova-a", uri, now.Add(-13*time.Hour))
	if !pins.Due("clean.example", now) {
		t.Error("чистый пин старше 12 ч должен быть просрочен")
	}
	pins.Pin("fresh.example", "sova-a", uri, now.Add(-time.Hour))
	if pins.Due("fresh.example", now) {
		t.Error("свежий пин не должен проверяться")
	}
	// После неудачи часы ускоряются: повтор через полчаса, не через 12 ч.
	pins.Pin("failed.example", "sova-a", uri, now.Add(-time.Hour))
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
}

func TestPinsMapAndSorted(t *testing.T) {
	now := time.Now()
	pins := &Pins{}
	pins.Pin("b.example", "sova-a", "", now)
	pins.Pin("a.example", "sova-b", "", now)
	pins.Domains["empty.example"] = &Pin{}
	got := pins.Map()
	if len(got) != 2 || got["b.example"] != "sova-a" || got["a.example"] != "sova-b" {
		t.Errorf("Map = %v", got)
	}
	if sorted := pins.Sorted(); len(sorted) != 3 || sorted[0] != "a.example" {
		t.Errorf("Sorted = %v", sorted)
	}
}
