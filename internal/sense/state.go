package sense

import (
	"fmt"
	"slices"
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
	Verdict string `json:"verdict,omitempty"` // restricted, ok, silent or timeout
	Flipped bool   `json:"flipped,omitempty"` // already carried by the managed hosts section
	Since   string `json:"since,omitempty"`   // RFC 3339, when the domain was flipped

	// Shopped is when a server sweep last ran for the domain, RFC 3339. An
	// empty sweep is expensive and finds nobody twice in a row: the domain
	// waits before it takes the sweep budget again.
	Shopped string `json:"shopped,omitempty"`

	// Warped is when the WARP exit was last asked about the domain, RFC
	// 3339. A silent tunnel is a verdict too: the domain waits as long as
	// after an empty sweep before it asks again.
	Warped string `json:"warped,omitempty"`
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
	st := empty()
	found, err := appdir.ReadJSON(path, st)
	if err != nil {
		return empty(), fmt.Errorf("cannot read %s: %w", path, err)
	}
	if !found {
		return empty(), nil
	}
	if st.Domains == nil {
		st.Domains = map[string]*Entry{}
	}
	return st, nil
}

func empty() *State { return &State{Domains: map[string]*Entry{}} }

// Save replaces the state file atomically. The file names the machine's
// destinations: it stays 0600, like selected.json.
func (s *State) Save(path string) error { return appdir.WriteJSON(path, s, 0o600) }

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
		if e != nil && e.Flipped {
			out = append(out, host)
		}
	}
	slices.Sort(out)
	return out
}

// cooling reports whether the domain was probed so recently that probing it
// again this tick would only spend the budget. An active restricted-tick
// streak is never on cooldown: the flip is waiting on it. Any other last
// verdict, Ticks or no Ticks, cools down on its own clock — a streak that
// went silent must not hold a probe slot every tick. A timestamp in the
// future (a clock that jumped) does not cool.
// The caller picks the cooldown per verdict.
func (e *Entry) cooling(now time.Time, cooldown time.Duration) bool {
	if e == nil || e.Last == "" {
		return false
	}
	if e.Ticks != 0 && e.Verdict == verdictRestricted {
		return false
	}
	last, err := time.Parse(time.RFC3339, e.Last)
	if err != nil || now.Before(last) {
		return false
	}
	return now.Sub(last) < cooldown
}

// recentlySwept reports whether a server sweep ran for the domain within the
// last cooldown.
func (e *Entry) recentlySwept(now time.Time, cooldown time.Duration) bool {
	return e != nil && within(e.Shopped, now, cooldown)
}

// recentlyWarped reports whether the WARP exit was asked about the domain
// within the last cooldown.
func (e *Entry) recentlyWarped(now time.Time, cooldown time.Duration) bool {
	return e != nil && within(e.Warped, now, cooldown)
}

// within reports whether the entry's clock named by stamp is less than
// cooldown old; a missing stamp is no clock, a stamp in the future (a clock
// that jumped) does not hold the domain.
func within(stamp string, now time.Time, cooldown time.Duration) bool {
	if stamp == "" {
		return false
	}
	last, err := time.Parse(time.RFC3339, stamp)
	if err != nil || now.Before(last) {
		return false
	}
	return now.Sub(last) < cooldown
}
