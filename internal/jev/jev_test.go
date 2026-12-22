package jev

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
)

type sentRequest struct {
	Model     string `json:"model"`
	State     any    `json:"state"`
	Questions map[string]struct {
		Type         string         `json:"type"`
		Instructions string         `json:"instructions"`
		Criteria     map[string]any `json:"criteria"`
	} `json:"questions"`
}

// fakeAPI answers /v1/systemone with body and status, and records what arrived.
func fakeAPI(t *testing.T, status int, body string) (*Client, *sentRequest, *string) {
	t.Helper()
	var got sentRequest
	var auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/systemone" {
			http.Error(w, "unexpected "+r.Method+" "+r.URL.Path, http.StatusNotFound)
			return
		}
		auth = r.Header.Get("Authorization")
		json.NewDecoder(r.Body).Decode(&got)
		w.WriteHeader(status)
		w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return &Client{APIKey: "secret-key", BaseURL: srv.URL}, &got, &auth
}

const goodAnswer = `{"model":"jev-1.14.0","answers":{"question":{"type":"choice","choice":"b","confidence":0.4,"probabilities":{"a":0.3,"b":0.7}}},"usage":{"input_tokens":10}}`

func TestChoose(t *testing.T) {
	c, got, auth := fakeAPI(t, http.StatusOK, goodAnswer)
	criteria := map[string]any{"a": "option A", "b": map[string]any{"why": "option B", "n": 2}, "c": nil}

	answer, err := c.Choose(context.Background(), map[string]any{"x": 1}, "pick one", criteria)
	want := Choice{Choice: "b", Confidence: 0.4, Probabilities: map[string]float64{"a": 0.3, "b": 0.7}}
	if err != nil || !reflect.DeepEqual(answer, want) {
		t.Fatalf("Choose = %+v, %v; want %+v", answer, err, want)
	}
	if *auth != "Bearer secret-key" {
		t.Errorf("Authorization = %q", *auth)
	}
	if got.Model != "jev-latest" || !reflect.DeepEqual(got.State, map[string]any{"x": float64(1)}) {
		t.Errorf("request carries model %q and state %v", got.Model, got.State)
	}
	q := got.Questions["question"]
	if q.Type != "choice" || q.Instructions != "pick one" || !reflect.DeepEqual(q.Criteria, map[string]any{"a": "option A", "b": map[string]any{"why": "option B", "n": float64(2)}, "c": nil}) {
		t.Errorf("question = %+v", q)
	}
}

func TestChooseFailures(t *testing.T) {
	criteria := map[string]any{"a": "A", "b": "B"}
	tests := []struct {
		name    string
		status  int
		body    string
		wantErr string
	}{
		{"server error", http.StatusBadGateway, "upstream down", "HTTP 502: upstream down"},
		{"rate limited", http.StatusTooManyRequests, `{"error":"slow down"}`, "HTTP 429"},
		{"not json", http.StatusOK, "<html>", "malformed response"},
		{"no answer", http.StatusOK, `{"answers":{}}`, "no choice answer"},
		{"other type", http.StatusOK, `{"answers":{"question":{"type":"noul","noul":0.9}}}`, "no choice answer"},
		{"choice outside distribution", http.StatusOK, `{"answers":{"question":{"type":"choice","choice":"z","probabilities":{"a":1}}}}`, `"z" is not among the offered options`},
	}
	for _, tc := range tests {
		c, _, _ := fakeAPI(t, tc.status, tc.body)
		_, err := c.Choose(context.Background(), "state", "q", criteria)
		if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("%s: error = %v, want it to contain %q", tc.name, err, tc.wantErr)
		}
	}
	var statusErr *HTTPError
	c, _, _ := fakeAPI(t, http.StatusBadGateway, "x")
	_, err := c.Choose(context.Background(), "state", "q", criteria)
	if !errors.As(err, &statusErr) || statusErr.Status != http.StatusBadGateway {
		t.Errorf("HTTPError not surfaced as *HTTPError: %v", err)
	}
}

func TestChooseTimesOut(t *testing.T) {
	// The API stalls until the test lets it go: the client's timeout is what
	// ends the call. The handler cannot park on the request context — a
	// cancelled bodyless request leaves the connection open until the server
	// answers, and Close would wait for the handler forever.
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
	}))
	defer func() { close(release); srv.Close() }()
	c := &Client{APIKey: "k", BaseURL: srv.URL, HTTP: &http.Client{Timeout: 20 * time.Millisecond}}
	_, err := c.Choose(context.Background(), "state", "q", map[string]any{"a": "A"})
	if err == nil {
		t.Fatal("Choose returned without an answer from a stalled API")
	}
	var netErr interface{ Timeout() bool }
	if !errors.As(err, &netErr) || !netErr.Timeout() {
		t.Errorf("error = %v, want a timeout", err)
	}
}

func TestChooseNeedsKey(t *testing.T) {
	c := &Client{}
	if _, err := c.Choose(context.Background(), "state", "q", map[string]any{"a": "A"}); err == nil || !strings.Contains(err.Error(), "no API key") {
		t.Errorf("error = %v, want no API key", err)
	}
}

func TestSnippet(t *testing.T) {
	if got := snippet([]byte("  abc\n")); got != "abc" {
		t.Errorf("snippet = %q", got)
	}
	if got := snippet([]byte(strings.Repeat("x", 250))); got != strings.Repeat("x", snippetLimit)+"…" {
		t.Errorf("long snippet = %q runes, want %d x and the ellipsis", got, snippetLimit)
	}
	if got := snippet([]byte(strings.Repeat("x", snippetLimit))); got != strings.Repeat("x", snippetLimit) {
		t.Errorf("a body exactly at the limit = %q, want it whole", got)
	}
}

func TestSnippetHidesTheKey(t *testing.T) {
	// An API that echoes the key it rejected must not put it into a log
	// through the error: whole, and in a tail the cut left behind.
	key := "sk-live-0123456789abcdef"
	if got := snippet([]byte(`{"error":"Incorrect API key provided: `+key+`"}`), key); strings.Contains(got, key) || !strings.Contains(got, "***") {
		t.Errorf("snippet = %q, want the key hidden", got)
	}
	// The cut lands inside the echoed key: its start is not a tail to keep.
	body := strings.Repeat("y", 190) + key
	if got := snippet([]byte(body), key); strings.Contains(got, "sk-live") || !strings.HasSuffix(got, "***…") {
		t.Errorf("snippet = %q, want the partial key hidden at the cut", got)
	}
	// A cut inside a multi-byte rune keeps the text valid.
	if got := snippet([]byte(strings.Repeat("я", 250)), key); !strings.HasSuffix(got, "…") || len([]rune(got)) != 201 {
		t.Errorf("snippet cut a rune in half: %q", got)
	}
	if got := snippet([]byte("plain"), ""); got != "plain" {
		t.Errorf("an empty secret mangled the text: %q", got)
	}
}

func TestHTTPErrorHidesTheKey(t *testing.T) {
	c, _, _ := fakeAPI(t, http.StatusUnauthorized, `{"error":"Incorrect API key provided: secret-key"}`)
	_, err := c.Choose(context.Background(), "state", "q", map[string]any{"a": "A"})
	var statusErr *HTTPError
	if !errors.As(err, &statusErr) || statusErr.Status != http.StatusUnauthorized || strings.Contains(err.Error(), "secret-key") {
		t.Errorf("err = %v; want the status kept and the key gone", err)
	}
}
