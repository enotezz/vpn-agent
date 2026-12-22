package pin

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"vpn-agent/internal/outbound"
)

func TestLoadMissingFileIsNoPin(t *testing.T) {
	st, err := Load(filepath.Join(t.TempDir(), "selected.json"))
	if err != nil || st.Tag != "" || len(st.History) != 0 {
		t.Fatalf("Load = %+v, %v; want an empty state", st, err)
	}
}

func TestLoadUnreadableFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "selected.json")
	os.WriteFile(path, []byte(`{"tag": "sova-de", `), 0o600)
	st, err := Load(path)
	if err == nil || st.Tag != "" || len(st.History) != 0 {
		t.Fatalf("Load = %+v, %v; want no pin and an error", st, err)
	}
}

var serverNL = outbound.Server{"tag": "sova-nl", "protocol": "vless", "id": "nl"}

func TestSaveLoadRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "selected.json")
	st := empty()
	st.Pin("sova-nl", "identity-nl", 0.42, map[string]float64{"sova-nl": 0.42, "sova-de": 0.1})
	st.Observe(serverNL, true, 400)
	st.Observe(serverNL, true, 300)
	st.Observe(serverNL, false, 0)
	if err := st.Save(path); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v, %v; want 0600", info.Mode().Perm(), err)
	}

	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.Tag != "sova-nl" || got.Since == "" || got.Confidence != 0.42 || got.Probabilities["sova-de"] != 0.1 || got.Identity != "identity-nl" {
		t.Errorf("state = %+v", got)
	}
	want := &Stats{PinnedRuns: 3, E2EFailures: 1, E2EMSAvg: 350, Identity: outbound.Identity(serverNL)}
	if h := got.History["sova-nl"]; *h != *want {
		t.Errorf("history = %+v, want %+v", h, want)
	}

	got.Unpin()
	if got.Tag != "" || got.Since != "" || got.Probabilities != nil || got.Identity != "" {
		t.Errorf("Unpin left %+v", got)
	}
}

func TestTarget(t *testing.T) {
	servers := []outbound.Server{
		{"tag": "sova-de", "protocol": "vless", "id": "de"},
		{"tag": "sova-nl", "protocol": "vless", "id": "nl"},
	}
	de, nl := outbound.Identity(servers[0]), outbound.Identity(servers[1])
	for _, tc := range []struct {
		name       string
		tag, ident string
		want       string
	}{
		{name: "no pin", tag: "", want: ""},
		{name: "tag gone", tag: "sova-fr", ident: de, want: ""},
		{name: "pin from before identities", tag: "sova-de", ident: "", want: "sova-de"},
		{name: "the pinned server", tag: "sova-de", ident: de, want: "sova-de"},
		{name: "tag renumbered onto another server", tag: "sova-de", ident: nl, want: ""},
	} {
		st := &State{Tag: tc.tag, Identity: tc.ident}
		if got := st.Target(servers); got != tc.want {
			t.Errorf("%s: Target = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestUnmarshalWithoutHistory(t *testing.T) {
	st := &State{}
	if err := json.Unmarshal([]byte(`{"tag":"sova-de"}`), st); err != nil || st.History != nil {
		t.Fatalf("json.Unmarshal = %v, history %v", err, st.History)
	}
	// A hand-written file without history must still accept observations.
	st.Observe(outbound.Server{"tag": "sova-de", "protocol": "vless"}, true, 10)
	if st.History["sova-de"].PinnedRuns != 1 {
		t.Error("Observe panicked-safe but did not record")
	}
}

func TestPruneHistoryDropsARenumberedServer(t *testing.T) {
	// The history belongs to the server, not to the tag: once sova-de is
	// another server, the old failures and timings must not follow it.
	de := outbound.Server{"tag": "sova-de", "protocol": "vless", "id": "old-de"}
	otherDE := outbound.Server{"tag": "sova-de", "protocol": "vless", "id": "new-de"}
	nl := outbound.Server{"tag": "sova-nl", "protocol": "vless", "id": "nl"}
	st := empty()
	st.Observe(de, false, 0)
	st.ObserveTCP(de, 900)
	st.ObserveTCP(nl, 50)
	// A history from before identities were kept follows the tag, as it did.
	st.History["sova-fr"] = &Stats{PinnedRuns: 2}

	st.PruneHistory([]outbound.Server{otherDE, nl})
	if _, kept := st.History["sova-de"]; kept {
		t.Error("the history of the old sova-de followed the tag onto another server")
	}
	if _, kept := st.History["sova-nl"]; !kept {
		t.Error("the history of a server still in place was dropped")
	}
	if _, kept := st.History["sova-fr"]; kept {
		t.Error("a server that left the list is still remembered")
	}
	st.History["sova-de"] = &Stats{PinnedRuns: 2} // no identity recorded
	st.PruneHistory([]outbound.Server{otherDE, nl})
	if _, kept := st.History["sova-de"]; !kept {
		t.Error("a history without identity is kept while the tag is in the list")
	}
}
