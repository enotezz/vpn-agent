// Package jev asks TypeSafe AI's Jev model typed questions. Jev answers with
// typed values and probability distributions rather than prose.
// Docs: https://docs.typesafe.ai/api/system-one
package jev

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const (
	// DefaultBaseURL is TypeSafe AI's System One endpoint; DefaultModel is
	// the model that answers Choice questions.
	DefaultBaseURL = "https://api.jev.example.com"
	DefaultModel   = "jev-latest"

	// Timeout bounds one request; the select timer asks again on its next tick.
	Timeout = 10 * time.Second

	maxResponse = 1 << 20
	questionID  = "question"
)

// Client calls the System One endpoint.
type Client struct {
	BaseURL string // DefaultBaseURL when empty
	APIKey  string
	Model   string       // DefaultModel when empty
	HTTP    *http.Client // Timeout when nil
}

// Choice is one answered Choice question.
type Choice struct {
	Choice        string             // the option with the highest probability
	Confidence    float64            // 0..1, from how spread out Probabilities is
	Probabilities map[string]float64 // the full distribution, summing to 1
}

// HTTPError is a non-2xx answer of the API.
type HTTPError struct {
	Status int
	Body   string
}

// Error names the status and the (redacted) body; the body already has the key
// hidden.
func (e *HTTPError) Error() string { return fmt.Sprintf("typesafe ai: HTTP %d: %s", e.Status, e.Body) }

type question struct {
	Type         string         `json:"type"`
	Instructions string         `json:"instructions"`
	Criteria     map[string]any `json:"criteria"`
}

type request struct {
	State     any                 `json:"state"`
	Model     string              `json:"model"`
	Questions map[string]question `json:"questions"`
}

type answer struct {
	Type          string             `json:"type"`
	Choice        string             `json:"choice"`
	Confidence    float64            `json:"confidence"`
	Probabilities map[string]float64 `json:"probabilities"`
}

type response struct {
	Answers map[string]answer `json:"answers"`
}

// Choose asks one Choice question about state. criteria maps every option to
// its description: a string, an object, or nil.
func (c *Client) Choose(ctx context.Context, state any, instructions string, criteria map[string]any) (Choice, error) {
	if c.APIKey == "" {
		return Choice{}, errors.New("typesafe ai: no API key")
	}
	base, model := c.BaseURL, c.Model
	if base == "" {
		base = DefaultBaseURL
	}
	if model == "" {
		model = DefaultModel
	}
	body, err := json.Marshal(request{State: state, Model: model, Questions: map[string]question{
		questionID: {Type: "choice", Instructions: instructions, Criteria: criteria},
	}})
	if err != nil {
		return Choice{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/systemone", bytes.NewReader(body))
	if err != nil {
		return Choice{}, err
	}
	req.Header.Set("Authorization", "Bearer "+c.APIKey)
	req.Header.Set("Content-Type", "application/json")
	client := c.HTTP
	if client == nil {
		client = &http.Client{Timeout: Timeout}
	}
	resp, err := client.Do(req)
	if err != nil {
		return Choice{}, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return Choice{}, err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		// The body is logged by the caller: an API that echoes the key it
		// rejected must not put it into a log through us.
		return Choice{}, &HTTPError{Status: resp.StatusCode, Body: snippet(data, c.APIKey)}
	}
	var out response
	if err := json.Unmarshal(data, &out); err != nil {
		return Choice{}, fmt.Errorf("typesafe ai: malformed response: %w", err)
	}
	a, ok := out.Answers[questionID]
	if !ok || a.Type != "choice" {
		return Choice{}, errors.New("typesafe ai: malformed response: no choice answer")
	}
	if _, ok := a.Probabilities[a.Choice]; !ok {
		return Choice{}, fmt.Errorf("typesafe ai: answer %q is not among the offered options", a.Choice)
	}
	return Choice{Choice: a.Choice, Confidence: a.Confidence, Probabilities: a.Probabilities}, nil
}

// snippetLimit is how much of an error body a message carries.
const snippetLimit = 200

// snippet shortens an error body for messages, at a rune boundary, with
// every secret replaced by ***: whole, and a tail that is the start of one
// (the cut may land inside an echoed key).
func snippet(b []byte, secrets ...string) string {
	s := string(bytes.TrimSpace(b))
	cut := false
	if r := []rune(s); len(r) > snippetLimit {
		s, cut = string(r[:snippetLimit]), true
	}
	for _, secret := range secrets {
		if secret != "" {
			s = hideTail(strings.ReplaceAll(s, secret, "***"), secret)
		}
	}
	if cut {
		s += "…"
	}
	return s
}

// redactPrefix is how short a fragment of a key may be and still be hidden.
const redactPrefix = 4

// hideTail replaces the end of s when it is the start of a secret: the cut
// may have landed inside an echoed key.
func hideTail(s, secret string) string {
	for n := min(len(secret)-1, len(s)); n >= redactPrefix; n-- {
		if strings.HasSuffix(s, secret[:n]) {
			return strings.TrimSuffix(s, secret[:n]) + "***"
		}
	}
	return s
}
