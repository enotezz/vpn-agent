package sense

import (
	"fmt"
	"os"
	"strings"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/hosts"
)

// autoMarker heads the hosts section sense manages: everything from the
// marker to the end of the file.
const autoMarker = "# --- auto: vpn-sense ---"

// ManualPart returns the text of the hosts file above the managed section:
// the part sense never rewrites. Everything from the marker on belongs to
// the section, so a section entry must never be mistaken for a manual one.
func ManualPart(text string) string {
	if i := strings.Index(text, autoMarker); i >= 0 {
		return text[:i]
	}
	return text
}

// ReadManual reads the hosts file and returns the entries above the managed
// section. The section itself is owned by the state file, not by this list.
func ReadManual(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read %s: %w", path, err)
	}
	return hosts.Parse(strings.NewReader(ManualPart(string(data))))
}

// UpdateAutoSection rewrites the managed tail of the hosts file to lines
// ("host # с date"). The manual part above the marker stays as it is; a file
// without the marker is all manual. An empty list removes the section again.
// The lines come from the state file, so a rewrite keeps the original dates.
func UpdateAutoSection(path string, lines []string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("cannot read %s: %w", path, err)
	}
	text := string(data)
	if len(lines) == 0 && !strings.Contains(text, autoMarker) {
		return nil // nothing to remove, nothing to add: the file stays untouched
	}
	manual := strings.TrimRight(ManualPart(text), "\n")

	var b strings.Builder
	b.WriteString(manual)
	if len(lines) > 0 {
		if b.Len() > 0 {
			b.WriteString("\n")
		}
		b.WriteString(autoMarker + "\n")
		b.WriteString("# Домены, добавленные vpn-sense: напрямую не отвечали, через роутер отвечали.\n")
		b.WriteString("# Чтобы вернуть домен на прямой доступ, удалите его здесь и из sense-state.json.\n")
		for _, l := range lines {
			b.WriteString(l + "\n")
		}
	} else if b.Len() > 0 {
		b.WriteString("\n")
	}
	perm := os.FileMode(0o644)
	if fi, err := os.Stat(path); err == nil {
		perm = fi.Mode().Perm() // не расширяем права, которые выставил владелец
	}
	return appdir.WriteAtomic(path, []byte(b.String()), perm)
}
