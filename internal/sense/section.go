package sense

import (
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/hosts"
)

const (
	// autoMarker heads the hosts section sense manages: everything from the
	// marker to the end of the file.
	autoMarker = "# --- auto: vpn-sense ---"

	sectionNote   = "# Домены, добавленные vpn-sense: напрямую не отвечали, через роутер отвечали."
	sectionRecipe = "# Чтобы вернуть домен на прямой доступ, добавьте в watch строку -домен."

	// rescuedNote heads the lines that were found below the marker written by
	// hand and moved above it.
	rescuedNote = "# --- перенесено из секции vpn-sense: строки, дописанные вручную ---"

	// hostsMode caps the mode of the rewritten hosts file: WriteAtomic keeps
	// the owner's own mode, a fresh file gets this one.
	hostsMode = 0o644
)

// sectionDate is the "с YYYY-MM-DD" of a section line's comment (the "#"
// itself is cut away before the match).
var sectionDate = regexp.MustCompile(`^\s*с\s*(\d{4}-\d{2}-\d{2})\s*$`)

// markerAt returns where the marker opens the managed section: on a line of
// its own, at the start of the file or right after a newline, with nothing
// but whitespace after it. A comment that merely quotes the marker is text,
// not a boundary: taking it for one would hand the whole tail of the file to
// the next rewrite.
func markerAt(text string) int {
	for i := 0; ; {
		j := strings.Index(text[i:], autoMarker)
		if j < 0 {
			return -1
		}
		at := i + j
		if at == 0 || text[at-1] == '\n' {
			rest := text[at+len(autoMarker):]
			if k := strings.IndexByte(rest, '\n'); k >= 0 {
				rest = rest[:k]
			}
			if strings.TrimSpace(rest) == "" {
				return at
			}
		}
		i = at + 1
	}
}

// manualPart is the text of the hosts file above the managed section: the
// part sense never rewrites. Everything from the marker on belongs to the
// section, so a section entry must never be mistaken for a manual one.
func manualPart(text string) string {
	if i := markerAt(text); i >= 0 {
		return text[:i]
	}
	return text
}

// autoPart is the managed section itself, "" without the marker.
func autoPart(text string) string {
	if i := markerAt(text); i >= 0 {
		return text[i:]
	}
	return ""
}

// sectionEntry is one hosts line of the managed section.
type sectionEntry struct {
	host  string
	since string // YYYY-MM-DD of the line, "" without a date
	raw   string // the line as written, trimmed
}

// sectionEntries lists the hosts entries of the managed section with the
// dates of their lines. A line that is no hosts entry is not carried along.
func sectionEntries(auto string) []sectionEntry {
	var entries []sectionEntry
	for _, raw := range strings.Split(auto, "\n") {
		raw = strings.TrimSpace(raw)
		line, comment, _ := strings.Cut(raw, "#")
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		domains, ips, rejected := hosts.Classify([]string{line})
		if len(rejected) > 0 {
			continue
		}
		host := line
		if len(domains) == 1 {
			host = domains[0]
		} else if len(ips) == 1 {
			host = ips[0]
		}
		var since string
		if m := sectionDate.FindStringSubmatch(comment); m != nil {
			since = m[1]
		}
		entries = append(entries, sectionEntry{host: host, since: since, raw: raw})
	}
	return entries
}

// readManual reads the hosts file and returns the entries above the managed
// section. The section itself is owned by the state file, not by this list.
func readManual(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read %s: %w", path, err)
	}
	return hosts.Parse(strings.NewReader(manualPart(string(data))))
}

// updateAutoSection rewrites the managed tail of the hosts file to lines
// ("host # с date"). The manual part above the marker stays as it is; a file
// without the marker is all manual. An empty list removes the section again.
// The lines come from the state file, so a rewrite keeps the original dates.
//
// The section lives at the end of the file, so a domain appended there by
// hand would vanish at the next rewrite. Such lines — in the old section,
// not among the new ones, not in gone — are moved above the marker as they
// were written, comment included, and returned, so the caller can say so.
func updateAutoSection(path string, lines, gone []string) (rescued []string, err error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read %s: %w", path, err)
	}
	text := string(data)
	kept := map[string]bool{}
	for _, l := range lines {
		host, _, _ := strings.Cut(l, "#")
		kept[strings.TrimSpace(host)] = true
	}
	for _, host := range gone {
		kept[host] = true
	}
	// A domain the user listed by hand above the marker needs no rescue: a
	// second line for it would be a duplicate.
	var listed []string
	if entries, err := hosts.Parse(strings.NewReader(manualPart(text))); err == nil {
		listed, _, _ = hosts.Classify(entries)
	}
	for _, e := range sectionEntries(autoPart(text)) {
		if !kept[e.host] && !hosts.Covers(listed, e.host) {
			rescued = append(rescued, e.raw)
		}
	}
	slices.Sort(rescued)
	if len(lines) == 0 && markerAt(text) < 0 {
		return nil, nil // nothing to remove, nothing to add: the file stays untouched
	}

	manual := strings.TrimRight(manualPart(text), "\n")
	var b strings.Builder
	b.WriteString(manual)
	if len(rescued) > 0 {
		if b.Len() > 0 {
			b.WriteString("\n")
		}
		b.WriteString(rescuedNote + "\n")
		for _, line := range rescued {
			b.WriteString(line + "\n")
		}
	}
	if len(lines) > 0 {
		if b.Len() > 0 {
			b.WriteString("\n")
		}
		b.WriteString(autoMarker + "\n")
		b.WriteString(sectionNote + "\n")
		b.WriteString(sectionRecipe + "\n")
		for _, l := range lines {
			b.WriteString(l + "\n")
		}
	} else if b.Len() > 0 {
		b.WriteString("\n")
	}
	return rescued, appdir.WriteAtomic(path, []byte(b.String()), hostsMode)
}

// sectionSince turns the date of a section line into the timestamp of a
// state entry: local midnight, so the line prints back as the same date.
func sectionSince(date string) string {
	t, err := time.ParseInLocation("2006-01-02", date, time.Local)
	if err != nil {
		return ""
	}
	return t.Format(time.RFC3339)
}

// lineDate is the date a section line carries for a domain: the day of its
// first flip, local time, today for a fresh one.
func lineDate(since string, now time.Time) string {
	t, err := time.Parse(time.RFC3339, since)
	if err != nil {
		t = now
	}
	return t.In(time.Local).Format("2006-01-02")
}
