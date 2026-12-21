package hosts

import (
	"reflect"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	in := "# header\n  typesafe.ai \t# trailing comment\n\n   \n*.example.com\n10.0.0.0/8\r\nlast line without newline"
	got, err := Parse(strings.NewReader(in))
	want := []string{"typesafe.ai", "*.example.com", "10.0.0.0/8", "last line without newline"}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("Parse() = %q, %v; want %q", got, err, want)
	}
}

func TestParseRejectsOversizedLine(t *testing.T) {
	// A line past the scanner limit must surface, not drop the rest of the list.
	in := "good.example\n" + strings.Repeat("a", maxLine) + "\nafter.example\n"
	got, err := Parse(strings.NewReader(in))
	if err == nil || !reflect.DeepEqual(got, []string{"good.example"}) {
		t.Fatalf("Parse() = %q, %v; want the lines before the long one and an error", got, err)
	}
}

func TestClassify(t *testing.T) {
	tests := []struct {
		in            string
		domain, ipNet string // exactly one of them is set
		wantErr       string
	}{
		{in: "typesafe.ai", domain: "typesafe.ai"},
		{in: "API.Typesafe.AI.", domain: "api.jev.example.com"},
		{in: "*.example.com", domain: "example.com"},
		{in: "under_score.example.com", domain: "under_score.example.com"},
		{in: "1.2.3.4", ipNet: "1.2.3.4/32"},
		{in: "*.1.2.3.4", ipNet: "1.2.3.4/32"},
		{in: "10.1.2.3/8", ipNet: "10.0.0.0/8"},
		{in: "10.1.2.3/255.255.255.0", ipNet: "10.1.2.0/24"},
		{in: "10.0.0.0/255.255.255.0", ipNet: "10.0.0.0/24"},
		{in: "fe80::1/64", ipNet: "fe80::/64"},
		{in: "bad..com", wantErr: "bad entry: bad..com"},
		{in: "-bad.com", wantErr: "bad entry: -bad.com"},
		{in: "exa mple.com", wantErr: "bad entry: exa mple.com"},
		{in: "999.1.1.1", wantErr: "bad IP entry: 999.1.1.1"},
		{in: "1.2.3.4/33", wantErr: "bad IP entry: 1.2.3.4/33"},
		{in: "1.2.3.4/255.0.255.0", wantErr: "bad IP entry: 1.2.3.4/255.0.255.0"},
		{in: "fe80::/255.255.255.0", wantErr: "bad IP entry: fe80::/255.255.255.0"},
		{in: "https://example.com", wantErr: "bad IP entry: https://example.com"},
	}
	for _, tc := range tests {
		domains, ips, err := Classify([]string{tc.in})
		switch {
		case tc.wantErr != "":
			if err == nil || !strings.HasPrefix(err.Error(), tc.wantErr) {
				t.Errorf("Classify(%q) error = %v, want prefix %q", tc.in, err, tc.wantErr)
			}
		case err != nil:
			t.Errorf("Classify(%q): %v", tc.in, err)
		case tc.domain != "" && (!reflect.DeepEqual(domains, []string{tc.domain}) || len(ips) != 0):
			t.Errorf("Classify(%q) = %q, %q; want domain %q", tc.in, domains, ips, tc.domain)
		case tc.ipNet != "" && (!reflect.DeepEqual(ips, []string{tc.ipNet}) || len(domains) != 0):
			t.Errorf("Classify(%q) = %q, %q; want network %q", tc.in, domains, ips, tc.ipNet)
		}
	}
}

func TestCovers(t *testing.T) {
	domains := []string{"youtube.com", "typesafe.ai"}
	yes := []string{"youtube.com", "www.youtube.com", "api.jev.example.com", "YouTube.com."}
	no := []string{"notyoutube.com", "youtube.com.evil.example", "typesafe.ai.evil.example", "typesafeai"}
	for _, host := range yes {
		if !Covers(domains, host) {
			t.Errorf("Covers(%q) = false", host)
		}
	}
	for _, host := range no {
		if Covers(domains, host) {
			t.Errorf("Covers(%q) = true", host)
		}
	}
	if Covers(nil, "youtube.com") {
		t.Error("an empty list covers nothing")
	}
}
