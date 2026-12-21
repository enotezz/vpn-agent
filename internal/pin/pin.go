// Package pin stores which server vpn-select has pinned as the active one.
package pin

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"time"

	"vpn-agent/internal/appdir"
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

	// OutOfList counts consecutive ticks on which the pinned server stayed
	// outside the selector's shortlist while it was pinned.
	OutOfList int `json:"out_of_list,omitempty"`

	History map[string]*Stats `json:"history"`
}

// Load reads the pin. A missing file is no pin; an unreadable one comes back
// as no pin together with the error.
func Load(path string) (*State, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return empty(), nil
		}
		return empty(), err
	}
	st := empty()
	if err := json.Unmarshal(data, st); err != nil {
		return empty(), fmt.Errorf("cannot read %s: %w", path, err)
	}
	return st, nil
}

func empty() *State { return &State{History: map[string]*Stats{}} }

// Save replaces selected.json atomically.
func (s *State) Save(path string) error {
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return appdir.WriteAtomic(path, data, 0o600)
}

// Pin makes tag the active server.
func (s *State) Pin(tag string, confidence float64, probabilities map[string]float64) {
	s.Tag, s.Since, s.Confidence, s.Probabilities = tag, time.Now().UTC().Format(time.RFC3339), confidence, probabilities
	s.OutOfList = 0
}

// Unpin hands the choice back to the leastPing balancer.
func (s *State) Unpin() {
	s.Tag, s.Since, s.Confidence, s.Probabilities, s.OutOfList = "", "", 0, nil, 0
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
