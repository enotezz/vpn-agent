package sense

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"sort"
	"time"

	"vpn-agent/internal/appdir"
)

// Verdicts of the last probe of a domain.
const (
	verdictRestricted = "restricted" // direct failed or answered >= 400, the router answered
	verdictOK         = "ok"         // direct answered < 400
	verdictSilent     = "silent"     // the VPN path answered, but not like a website (400/404 root): no evidence either way
	verdictTimeout    = "timeout"    // the VPN path dropped the connection: likely transient, retry soon
)

// Entry is what earlier sense ticks observed about one domain.
type Entry struct {
	Ticks   int    `json:"ticks,omitempty"`   // consecutive restricted verdicts
	Last    string `json:"last,omitempty"`    // RFC 3339, the last probe of the domain
	Verdict string `json:"verdict,omitempty"` // restricted, ok, or silent
	Flipped bool   `json:"flipped,omitempty"` // already carried by the managed hosts section
	Since   string `json:"since,omitempty"`   // RFC 3339, when the domain was flipped
}

// State is sense-state.json. It is the source of truth of the managed hosts
// section: a domain flipped stays flipped until its entry leaves this file.
type State struct {
	Domains map[string]*Entry `json:"domains"`

	// Global is the router's shared target of the last saved tick. When it
	// changes, every domain pin is due at once: the sites must migrate to
	// the new address within a tick, not within half a day.
	Global string `json:"global,omitempty"`
}

// Load reads the state. A missing file is an empty state; an unreadable one is
// a hard error — silently resetting the ticks would re-flip domains the user
// removed from the managed section on purpose.
func Load(path string) (*State, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return empty(), nil
		}
		return empty(), fmt.Errorf("cannot read %s: %w", path, err)
	}
	st := empty()
	if err := json.Unmarshal(data, st); err != nil {
		return empty(), fmt.Errorf("cannot read %s: %w", path, err)
	}
	return st, nil
}

func empty() *State { return &State{Domains: map[string]*Entry{}} }

// Save replaces the state file atomically. The file names the machine's
// destinations: it stays 0600, like selected.json.
func (s *State) Save(path string) error {
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return appdir.WriteAtomic(path, data, 0o600)
}

// entry returns the entry of host, creating it on demand.
func (s *State) entry(host string) *Entry {
	if s.Domains == nil {
		s.Domains = map[string]*Entry{}
	}
	e := s.Domains[host]
	if e == nil {
		e = &Entry{}
		s.Domains[host] = e
	}
	return e
}

// flipped lists the domains this state carries in the managed hosts section,
// sorted for a stable section.
func (s *State) flipped() []string {
	var out []string
	for host, e := range s.Domains {
		if e.Flipped {
			out = append(out, host)
		}
	}
	sort.Strings(out)
	return out
}

// cooling reports whether the domain was probed so recently that probing it
// again this tick would only spend the budget. An active restricted-tick
// streak (Ticks > 0) is never on cooldown: the flip is waiting on it.
// The caller picks the cooldown per verdict.
func (e *Entry) cooling(now time.Time, cooldown time.Duration) bool {
	if e == nil || e.Ticks != 0 || e.Last == "" {
		return false
	}
	last, err := time.Parse(time.RFC3339, e.Last)
	return err == nil && now.Sub(last) < cooldown
}
