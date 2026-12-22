// Package domainpin stores domain-pins.json: the hosts domains that answer
// only through one particular exit — a server of the subscription, or the
// WARP tunnel (warp.Tag). sense owns the file; the config builder reads it.
// A pin refines the hosts rule, it never replaces it.
package domainpin

import (
	"fmt"
	"maps"
	"slices"
	"time"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/outbound"
	"vpn-agent/internal/warp"
)

// The verification clocks of a pin. checkEvery is how long a pin rides
// without re-verification; retryEvery is the faster clock after a failed
// verification — Netflix-like shields drop a fraction of handshakes from
// datacenter IPs, so one drop proves nothing.
const (
	checkEvery = 12 * time.Hour
	retryEvery = 30 * time.Minute
)

// Pin is one hosts domain pinned to one exit — a server's tag, or warp.Tag
// for the WARP tunnel: the exit address it names is the only one known to
// serve the domain.
type Pin struct {
	Tag     string `json:"tag"`
	Since   string `json:"since"`             // RFC 3339, the last (re)pin
	Checked string `json:"checked,omitempty"` // RFC 3339, the last verification
	Fails   int    `json:"fails,omitempty"`   // consecutive failed verifications
	URL     string `json:"url,omitempty"`     // the URL the pin was verified with, empty means the https root

	// Identity is outbound.Identity of the pinned server. A tag is renumbered
	// by the subscription; the identity tells a renumbered tag from the
	// server the pin chose.
	Identity string `json:"identity,omitempty"`

	// Shopped is when a server sweep last ran for the domain, RFC 3339. An
	// empty sweep is expensive and finds nobody twice in a row: the domain
	// waits before it takes the sweep budget again.
	Shopped string `json:"shopped,omitempty"`
}

// Pins is domain-pins.json.
type Pins struct {
	Domains map[string]*Pin `json:"domains"`
}

// Load reads domain-pins.json. A missing file is an empty set; an unreadable
// one is a hard error — the caller decides whether to skip the tick or to
// refuse the config. A null entry carries nothing and is dropped.
func Load(path string) (*Pins, error) {
	pins := &Pins{}
	found, err := appdir.ReadJSON(path, pins)
	if err != nil {
		return nil, fmt.Errorf("cannot read %s: %w", path, err)
	}
	if !found {
		pins.Domains = map[string]*Pin{}
	}
	for domain, e := range pins.Domains {
		if e == nil {
			delete(pins.Domains, domain)
		}
	}
	return pins, nil
}

// Save replaces the file atomically, readable by the owner only: a pinned
// URL may carry a query the user would rather keep to themselves.
func (p *Pins) Save(path string) error { return appdir.WriteJSON(path, p, 0o600) }

// Pin pins domain to tag, resetting the verification history. identity is
// outbound.Identity of the server behind the tag, "" when unknown.
func (p *Pins) Pin(domain, tag, rawURL, identity string, now time.Time) {
	if p.Domains == nil {
		p.Domains = map[string]*Pin{}
	}
	p.Domains[domain] = &Pin{
		Tag:      tag,
		Since:    now.UTC().Format(time.RFC3339),
		Checked:  now.UTC().Format(time.RFC3339),
		URL:      rawURL,
		Identity: identity,
	}
}

// Verified records the outcome of one verification. ok resets the failure
// count; a failure grows it toward the sweep threshold.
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
// checkEvery after a clean one, retryEvery after a failure. A timestamp in
// the future (a clock that jumped) does not postpone the check.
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
	if err != nil || now.Before(t) {
		return true
	}
	wait := checkEvery
	if e.Fails > 0 {
		wait = retryEvery
	}
	return now.Sub(t) >= wait
}

// Swept records a server sweep for the domain.
func (p *Pins) Swept(domain string, now time.Time) {
	if e := p.Domains[domain]; e != nil {
		e.Shopped = now.UTC().Format(time.RFC3339)
	}
}

// RecentlySwept reports whether the domain took the sweep budget within the
// last cooldown: two empty sweeps in a row are one too many.
func (p *Pins) RecentlySwept(domain string, now time.Time, cooldown time.Duration) bool {
	e := p.Domains[domain]
	if e == nil || e.Shopped == "" {
		return false
	}
	t, err := time.Parse(time.RFC3339, e.Shopped)
	if err != nil || now.Before(t) {
		return false
	}
	return now.Sub(t) < cooldown
}

// Target is the URL a verification of the domain requests: the one the pin
// was measured with, else what root makes of the domain (the https origin).
func (e *Pin) Target(domain string, root func(host string) string) string {
	if e.URL != "" {
		return e.URL
	}
	return root(domain)
}

// Map returns domain → tag; empty for a set that could not be read.
func (p *Pins) Map() map[string]string {
	out := make(map[string]string)
	if p == nil {
		return out
	}
	for domain, e := range p.Domains {
		if e != nil && e.Tag != "" {
			out[domain] = e.Tag
		}
	}
	return out
}

// Routed is the pin set the config builder takes: domain → tag for every pin
// whose server is still in the list under the pinned identity, and for every
// WARP pin — WARP is no server of the list, so the builder decides whether
// the tunnel is there to route it. The others come back in dropped: a tag
// that left the list, or was renumbered onto another server, falls back to
// the shared target.
func (p *Pins) Routed(servers []outbound.Server) (rules map[string]string, dropped []string) {
	rules = make(map[string]string)
	if p == nil {
		return rules, nil
	}
	for domain, e := range p.Domains {
		switch {
		case e == nil || e.Tag == "":
		case e.Tag == warp.Tag, outbound.HasServer(servers, e.Tag, e.Identity):
			rules[domain] = e.Tag
		default:
			dropped = append(dropped, domain)
		}
	}
	slices.Sort(dropped)
	return rules, dropped
}

// Sorted lists the pinned domains in a stable order; empty for a set that
// could not be read.
func (p *Pins) Sorted() []string {
	if p == nil {
		return nil
	}
	return slices.Sorted(maps.Keys(p.Domains))
}
