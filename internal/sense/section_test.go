package sense

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const manualHosts = `# vpn-slice hosts — listed targets go through the SOVA vless servers
# After editing run:  vpn-slice
typesafe.ai
youtube.com
`

func read(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestUpdateAutoSectionAppends(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hosts")
	os.WriteFile(path, []byte(manualHosts), 0o644)
	lines := []string{"x.example # с 2026-12-22", "a.example # с 2026-12-22"}
	if rescued, err := updateAutoSection(path, lines, nil); err != nil || len(rescued) != 0 {
		t.Fatalf("rescued = %q, err = %v", rescued, err)
	}
	got := read(t, path)
	if !strings.HasPrefix(got, manualHosts) {
		t.Errorf("ручная часть изменена:\n%s", got)
	}
	if !strings.Contains(got, autoMarker) ||
		!strings.Contains(got, "a.example # с 2026-12-22\n") ||
		!strings.Contains(got, "x.example # с 2026-12-22\n") ||
		!strings.Contains(got, sectionRecipe) {
		t.Errorf("секция не на месте:\n%s", got)
	}
}

func TestUpdateAutoSectionReplaces(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hosts")
	os.WriteFile(path, []byte(manualHosts+autoMarker+"\n# комментарий\nold.example # с 2026-01-01\n"), 0o644)

	// old.example was released on purpose: it goes, and is not rescued.
	if rescued, err := updateAutoSection(path, []string{"new.example # с 2026-12-22"}, []string{"old.example"}); err != nil || len(rescued) != 0 {
		t.Fatalf("rescued = %q, err = %v", rescued, err)
	}
	got := read(t, path)
	if strings.Contains(got, "old.example") || strings.Contains(got, "# комментарий") {
		t.Errorf("старая секция не заменена:\n%s", got)
	}
	if strings.Count(got, autoMarker) != 1 || !strings.Contains(got, "new.example # с 2026-12-22\n") {
		t.Errorf("секция после замены:\n%s", got)
	}
	if strings.Count(got, "typesafe.ai") != 1 {
		t.Errorf("ручная часть задублирована:\n%s", got)
	}
}

func TestUpdateAutoSectionRemovesAndSkipsNoop(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hosts")
	os.WriteFile(path, []byte(manualHosts+autoMarker+"\nold.example\n"), 0o644)
	if _, err := updateAutoSection(path, nil, []string{"old.example"}); err != nil {
		t.Fatal(err)
	}
	if got := read(t, path); got != manualHosts {
		t.Errorf("пустая секция должна удалиться целиком, осталось:\n%s", got)
	}
	// Ни секции, ни доменов: файл не переписывается зря.
	untouched := filepath.Join(t.TempDir(), "hosts")
	os.WriteFile(untouched, []byte(manualHosts), 0o644)
	before, _ := os.Stat(untouched)
	if _, err := updateAutoSection(untouched, nil, nil); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.Stat(untouched); after.ModTime() != before.ModTime() {
		t.Error("пустой апдейт не должен трогать файл")
	}
}

func TestUpdateAutoSectionRescuesAppendedLines(t *testing.T) {
	// A domain appended by hand lands below the marker, because the section
	// is the end of the file. It must not vanish at the next rewrite: it
	// moves above the marker, and the caller hears about it.
	path := filepath.Join(t.TempDir(), "hosts")
	os.WriteFile(path, []byte(manualHosts+autoMarker+"\n"+sectionNote+"\nkept.example # с 2026-12-20\n"), 0o644)
	os.WriteFile(path, []byte(read(t, path)+"appended.example\n"), 0o644)
	rescued, err := updateAutoSection(path, []string{"kept.example # с 2026-12-20"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(rescued) != 1 || rescued[0] != "appended.example" {
		t.Fatalf("rescued = %v, хочется appended.example", rescued)
	}
	got := read(t, path)
	marker := strings.Index(got, autoMarker)
	if appended := strings.Index(got, "appended.example\n"); appended < 0 || appended > marker || strings.Count(got, "appended.example") != 1 {
		t.Errorf("дописанная строка не перенесена над маркер:\n%s", got)
	}
	if !strings.Contains(got, rescuedNote) || !strings.Contains(got, "kept.example # с 2026-12-20\n") {
		t.Errorf("секция после переноса:\n%s", got)
	}
	// A domain the user listed by hand above the marker is no stray: a
	// state entry without a section line is a duplicate, not a rescue.
	path = filepath.Join(t.TempDir(), "hosts")
	os.WriteFile(path, []byte(manualHosts+"manual.example\n"+autoMarker+"\nmanual.example # с 2026-12-20\n"), 0o644)
	if rescued, err := updateAutoSection(path, nil, nil); err != nil || len(rescued) != 0 {
		t.Errorf("rescued = %v, err = %v; хочу ничего: домен уже в ручной части", rescued, err)
	}
}

func TestUpdateAutoSectionPreservesMode(t *testing.T) {
	// Права, выставленные владельцем, не расширяются при перезаписи секции.
	path := filepath.Join(t.TempDir(), "hosts")
	os.WriteFile(path, []byte(manualHosts), 0o600)
	if _, err := updateAutoSection(path, []string{"x.example # с 2026-12-22"}, nil); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("права переписаны: %v", fi.Mode().Perm())
	}
}

func TestUpdateAutoSectionMissingFile(t *testing.T) {
	if _, err := updateAutoSection(filepath.Join(t.TempDir(), "absent"), []string{"x.example # с 2026-12-22"}, nil); err == nil {
		t.Error("нет hosts — ошибка: flip без списка невозможен")
	}
}

func TestMarkerIsAWholeLine(t *testing.T) {
	// A comment quoting the marker is text, not a boundary: taking it for
	// one would hand every manual entry below it to the next rewrite.
	text := "# так выглядит маркер: " + autoMarker + "\ntypesafe.ai\nyoutube.com\n"
	if got := markerAt(text); got != -1 {
		t.Errorf("markerAt = %d для цитаты в комментарии", got)
	}
	if got := manualPart(text); got != text {
		t.Errorf("manualPart обрезал ручную часть по цитате:\n%s", got)
	}
	if got := autoPart(text); got != "" {
		t.Errorf("autoPart = %q, хочется пусто", got)
	}
	real := manualHosts + autoMarker + "\nx.example # с 2026-12-22\n"
	if got := markerAt(real); got != len(manualHosts) {
		t.Errorf("markerAt = %d, хочется %d", got, len(manualHosts))
	}
	if got := markerAt(autoMarker); got != 0 {
		t.Errorf("маркер в начале файла: markerAt = %d", got)
	}
	if got := markerAt("prefix " + autoMarker + "\n"); got != -1 {
		t.Errorf("маркер с текстом до него на строке принят за границу: %d", got)
	}
}

func TestSectionEntries(t *testing.T) {
	auto := autoMarker + "\n" + sectionNote + "\n" + sectionRecipe + "\na.example # с 2026-12-20\nb.example # с 2026-12-21\n# комментарий\ngarbage here\n1.2.3.4\n"
	got := sectionEntries(auto)
	if len(got) != 3 || got[0].host != "a.example" || got[0].since != "2026-12-20" || got[1].since != "2026-12-21" || got[2].host != "1.2.3.4/32" {
		t.Errorf("sectionEntries = %+v", got)
	}
}

func TestLineDateIsLocal(t *testing.T) {
	// The date on the line is the local day of the flip, not the UTC one.
	now := time.Date(2026, 12, 23, 1, 0, 0, 0, time.Local)
	if got := lineDate(now.Format(time.RFC3339), now); got != "2026-12-23" {
		t.Errorf("lineDate = %q, хочется 2026-12-23", got)
	}
	// A flip date from an adopted line survives the round trip through the
	// state: the same date comes back.
	since := sectionSince("2026-12-20")
	if since == "" || lineDate(since, now) != "2026-12-20" {
		t.Errorf("adopted line date: since = %q, back = %q", since, lineDate(since, now))
	}
	if lineDate("", now) != now.Format("2006-01-02") || sectionSince("garbage") != "" {
		t.Error("a missing date falls back to today; a bad one is none")
	}
}
