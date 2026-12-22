// Package pin stores which server vpn-select has pinned as the active one.
package pin

import (
	"fmt"
	"time"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/outbound"
)

// TCPSmoothing is the weight of the newest handshake time in the smoothed
// average that ranks the servers: low enough to see past a single spiky tick.
var TCPSmoothing = 0.3

// Stats is what earlier select ticks observed about a server.
type Stats struct {
	PinnedRuns  int     `json:"pinned_runs"`  // ticks with this server active
	E2EFailures int     `json:"e2e_failures"` // of those, ticks whose end-to-end probe through it failed
	E2EMSAvg    float64 `json:"e2e_ms_avg"`   // mean time of the successful end-to-end probes

	TCPTicks int     `json:"tcp_ticks"`  // ticks in which the server answered the handshake probe
	TCPMSAvg float64 `json:"tcp_ms_avg"` // exponentially smoothed handshake time
}

// State is selected.json.
type State struct {
	Tag           string             `json:"tag,omitempty"`   // the pinned outbound; absent means no pin
	Since         string             `json:"since,omitempty"` // RFC 3339, when the pin was set
	Confidence    float64            `json:"confidence,omitempty"`
	Probabilities map[string]float64 `json:"probabilities,omitempty"` // Jev's leading options when the pin was set

	// Identity is outbound.Identity of the pinned server. The subscription
	// renumbers tags; once sova-de-2 is another server, the pin is gone with
	// the one it chose.
	Identity string `json:"identity,omitempty"`

	// OutOfList counts consecutive ticks on which the pinned server stayed
	// outside the selector's shortlist while it was pinned.
	OutOfList int `json:"out_of_list,omitempty"`

	// History is what earlier ticks observed, keyed by tag; entries of servers
	// that left the list are pruned every tick.
	History map[string]*Stats `json:"history"`
}

// Load reads the pin. A missing file is no pin; an unreadable one comes back
// as no pin together with the error.
func Load(path string) (*State, error) {
	st := empty()
	found, err := appdir.ReadJSON(path, st)
	if err != nil {
		return empty(), fmt.Errorf("cannot read %s: %w", path, err)
	}
	if !found {
		return st, nil
	}
	if st.History == nil {
		st.History = map[string]*Stats{}
	}
	return st, nil
}

func empty() *State { return &State{History: map[string]*Stats{}} }

// Save replaces selected.json atomically.
func (s *State) Save(path string) error { return appdir.WriteJSON(path, s, 0o600) }

// Target is the tag the hosts list routes to while the pin holds: the pinned
// tag, as long as the list still carries it under the recorded identity; ""
// once the tag is gone, or was renumbered onto another server.
func (s *State) Target(servers []outbound.Server) string {
	if s.Tag == "" || !outbound.HasServer(servers, s.Tag, s.Identity) {
		return ""
	}
	return s.Tag
}

// Pin makes tag the active server. identity is outbound.Identity of it.
func (s *State) Pin(tag, identity string, confidence float64, probabilities map[string]float64) {
	s.Tag, s.Identity, s.Since = tag, identity, time.Now().UTC().Format(time.RFC3339)
	s.Confidence, s.Probabilities = confidence, probabilities
	s.OutOfList = 0
}

// Unpin hands the choice back to the leastPing balancer.
func (s *State) Unpin() {
	s.Tag, s.Identity, s.Since, s.Confidence, s.Probabilities, s.OutOfList = "", "", "", 0, nil, 0
}

// Observe records one tick with tag active.
func (s *State) Observe(tag string, e2eOK bool, e2eMS float64) {
	h := s.stats(tag)
	h.PinnedRuns++
	if !e2eOK {
		h.E2EFailures++
		return
	}
	succeeded := float64(h.PinnedRuns - h.E2EFailures)
	h.E2EMSAvg += (e2eMS - h.E2EMSAvg) / succeeded
}

// ObserveTCP folds one tick's average handshake time into the smoothed average.
func (s *State) ObserveTCP(tag string, ms float64) {
	h := s.stats(tag)
	h.TCPTicks++
	if h.TCPTicks == 1 {
		h.TCPMSAvg = ms
		return
	}
	h.TCPMSAvg += TCPSmoothing * (ms - h.TCPMSAvg)
}

func (s *State) stats(tag string) *Stats {
	if s.History == nil {
		s.History = map[string]*Stats{}
	}
	h := s.History[tag]
	if h == nil {
		h = &Stats{}
		s.History[tag] = h
	}
	return h
}
