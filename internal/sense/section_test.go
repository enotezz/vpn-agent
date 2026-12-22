package sense

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const manualPart = `# vpn-slice hosts — listed targets go through the SOVA vless servers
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
	os.WriteFile(path, []byte(manualPart), 0o644)
	lines := []string{"x.example # с 2026-12-22", "a.example # с 2026-12-22"}
	if err := UpdateAutoSection(path, lines); err != nil {
		t.Fatal(err)
	}
	got := read(t, path)
	if !strings.HasPrefix(got, manualPart) {
		t.Errorf("ручная часть изменена:\n%s", got)
	}
	if !strings.Contains(got, autoMarker) ||
		!strings.Contains(got, "a.example # с 2026-12-22\n") ||
		!strings.Contains(got, "x.example # с 2026-12-22\n") {
		t.Errorf("секция не на месте:\n%s", got)
	}
}

func TestUpdateAutoSectionReplaces(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hosts")
	os.WriteFile(path, []byte(manualPart+autoMarker+"\n# комментарий\nold.example # с 2026-01-01\n"), 0o644)

	if err := UpdateAutoSection(path, []string{"new.example # с 2026-12-22"}); err != nil {
		t.Fatal(err)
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
	os.WriteFile(path, []byte(manualPart+autoMarker+"\nold.example\n"), 0o644)
	if err := UpdateAutoSection(path, nil); err != nil {
		t.Fatal(err)
	}
	if got := read(t, path); got != manualPart {
		t.Errorf("пустая секция должна удалиться целиком, осталось:\n%s", got)
	}
	// Ни секции, ни доменов: файл не переписывается зря.
	untouched := filepath.Join(t.TempDir(), "hosts")
	os.WriteFile(untouched, []byte(manualPart), 0o644)
	before := read(t, untouched)
	if err := UpdateAutoSection(untouched, nil); err != nil {
		t.Fatal(err)
	}
	if read(t, untouched) != before {
		t.Error("пустой апдейт не должен трогать файл")
	}
}

func TestUpdateAutoSectionPreservesMode(t *testing.T) {
	// Права, выставленные владельцем, не расширяются при перезаписи секции.
	path := filepath.Join(t.TempDir(), "hosts")
	os.WriteFile(path, []byte(manualPart), 0o600)
	if err := UpdateAutoSection(path, []string{"x.example # с 2026-12-22"}); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("права перезаписаны: %v", fi.Mode().Perm())
	}
}

func TestUpdateAutoSectionMissingFile(t *testing.T) {
	if err := UpdateAutoSection(filepath.Join(t.TempDir(), "absent"), []string{"x.example # с 2026-12-22"}); err == nil {
		t.Error("нет hosts — ошибка: flip без списка невозможен")
	}
}
