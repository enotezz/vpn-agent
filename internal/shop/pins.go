package shop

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

// The verification clocks of a pin. CheckEvery is how long a pin rides
// without re-verification; RetryEvery is the faster clock after a failed
// verification — Netflix-like shields drop a fraction of handshakes from
// datacenter IPs, so one drop proves nothing.
const (
	CheckEvery = 12 * time.Hour
	RetryEvery = 30 * time.Minute

	// FailsToShop is the failed verifications in a row that trigger a new
	// sweep of the servers.
	FailsToShop = 2
)

// Pin is one hosts domain pinned to one server: its exit address is the only
// one known to serve the domain.
type Pin struct {
	Tag     string `json:"tag"`
	Since   string `json:"since"`             // RFC 3339, the last (re)pin
	Checked string `json:"checked,omitempty"` // RFC 3339, the last verification
	Fails   int    `json:"fails,omitempty"`   // consecutive failed verifications
	URL     string `json:"url,omitempty"`     // the URL the pin was verified with, empty means the https root
}

// Pins is domain-pins.json: hosts domains that answer only through one
// particular server. sense owns the file; the config builder reads it. A pin
// refines the hosts rule, it never replaces it.
type Pins struct {
	Domains map[string]*Pin `json:"domains"`
}

// Load reads domain-pins.json. A missing file is an empty set; an unreadable
// one is a hard error — the caller decides whether to skip the tick or to
// refuse the config.
func Load(path string) (*Pins, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return &Pins{Domains: map[string]*Pin{}}, nil
		}
		return nil, fmt.Errorf("cannot read %s: %w", path, err)
	}
	pins := &Pins{}
	if err := json.Unmarshal(data, pins); err != nil {
		return nil, fmt.Errorf("cannot read %s: %w", path, err)
	}
	if pins.Domains == nil {
		pins.Domains = map[string]*Pin{}
	}
	return pins, nil
}

// Save replaces the file atomically. Domains and tags only, no credentials:
// the file stays 0644 like hosts.
func (p *Pins) Save(path string) error {
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return appdir.WriteAtomic(path, data, 0o644)
}

// Pin pins domain to tag, resetting the verification history.
func (p *Pins) Pin(domain, tag, rawURL string, now time.Time) {
	if p.Domains == nil {
		p.Domains = map[string]*Pin{}
	}
	p.Domains[domain] = &Pin{
		Tag:     tag,
		Since:   now.UTC().Format(time.RFC3339),
		Checked: now.UTC().Format(time.RFC3339),
		URL:     rawURL,
	}
}

// Verified records the outcome of one verification. ok resets the failure
// count; a failure grows it toward FailsToShop.
func (p *Pins) Verified(domain string, now time.Time, ok bool) {
	e := p.Domains[domain]
	if e == nil {
		return
	}
	e.Checked = now.UTC().Format(time.RFC3339)
	if ok {
		e.Fails = 0
	} else {
		e.Fails++
	}
}

// Due reports whether the pin waited long enough for its next verification:
// CheckEvery after a clean one, RetryEvery after a failure.
func (p *Pins) Due(domain string, now time.Time) bool {
	e := p.Domains[domain]
	if e == nil {
		return false
	}
	last := e.Checked
	if last == "" {
		last = e.Since
	}
	if last == "" {
		return true
	}
	t, err := time.Parse(time.RFC3339, last)
	if err != nil {
		return true
	}
	wait := CheckEvery
	if e.Fails > 0 {
		wait = RetryEvery
	}
	return now.Sub(t) >= wait
}

// Map returns domain → tag, the shape the config builder takes.
func (p *Pins) Map() map[string]string {
	out := make(map[string]string, len(p.Domains))
	for domain, e := range p.Domains {
		if e != nil && e.Tag != "" {
			out[domain] = e.Tag
		}
	}
	return out
}

// Sorted lists the pinned domains in a stable order.
func (p *Pins) Sorted() []string {
	out := make([]string, 0, len(p.Domains))
	for domain := range p.Domains {
		out = append(out, domain)
	}
	sort.Strings(out)
	return out
}
