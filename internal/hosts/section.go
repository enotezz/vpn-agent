package hosts

import (
	"strings"

	"vpn-agent/internal/config"
)

// The managed section of the hosts file: the tail vpn-sense owns, from its
// marker to the end of the file. vpn-sense rewrites the section, vpnctl adds
// above it; both go through this one definition of the boundary, so the file
// has a single convention of what is manual and what is managed.

// Marker heads the hosts section vpn-sense manages: everything from the
// marker to the end of the file.
func Marker() string { return config.Get().Hosts.Marker }

// MarkerAt returns where the marker opens the managed section: on a line of
// its own, at the start of the file or right after a newline, with nothing
// but whitespace after it. A comment that merely quotes the marker is text,
// not a boundary: taking it for one would hand the whole tail of the file to
// the next rewrite.
func MarkerAt(text string) int {
	marker := Marker()
	for i := 0; ; {
		j := strings.Index(text[i:], marker)
		if j < 0 {
			return -1
		}
		at := i + j
		if at == 0 || text[at-1] == '\n' {
			rest := text[at+len(marker):]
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

// SplitAt splits the hosts file at the managed section: manual is everything
// above the marker — the whole file without it — and auto is the section
// itself, "" without the marker.
func SplitAt(text string) (manual, auto string) {
	if i := MarkerAt(text); i >= 0 {
		return text[:i], text[i:]
	}
	return text, ""
}
