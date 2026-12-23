package hosts

import (
	"reflect"
	"strings"
	"testing"

	"vpn-agent/internal/config"
)

func TestParse(t *testing.T) {
	in := "# header\n  typesafe.ai \t# trailing comment\n\n   \n*.example.com\n10.0.0.0/8\r\nlast line without newline"
	got, err := Parse(strings.NewReader(in))
	want := []string{"typesafe.ai", "*.example.com", "10.0.0.0/8", "last line without newline"}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("Parse() = %q, %v; want %q", got, err, want)
	}
}

func TestParseDropsBOM(t *testing.T) {
	// An editor that saves a UTF-8 BOM must not turn the first entry into a
	// name no resolver knows.
	got, err := Parse(strings.NewReader("\uFEFFtypesafe.ai\nyoutube.com\n"))
	if err != nil || !reflect.DeepEqual(got, []string{"typesafe.ai", "youtube.com"}) {
		t.Fatalf("Parse() = %q, %v", got, err)
	}
}

func TestParseRejectsOversizedLine(t *testing.T) {
	// A line past the scanner limit must surface, not drop the rest of the list.
	in := "good.example\n" + strings.Repeat("a", config.Get().Hosts.MaxLine) + "\nafter.example\n"
	got, err := Parse(strings.NewReader(in))
	if err == nil || !reflect.DeepEqual(got, []string{"good.example"}) {
		t.Fatalf("Parse() = %q, %v; want the lines before the long one and an error", got, err)
	}
}

func TestClassify(t *testing.T) {
	tests := []struct {
		in            string
		domain, ipNet string // exactly one of them is set
		rejected      string // the prefix of the rejection; empty when the entry is taken
	}{
		{in: "typesafe.ai", domain: "typesafe.ai"},
		{in: "API.Example.COM.", domain: "api.example.com"},
		{in: "*.example.com", domain: "example.com"},
		{in: "under_score.example.com", domain: "under_score.example.com"},
		{in: "1.2.3.4", ipNet: "1.2.3.4/32"},
		{in: "*.1.2.3.4", ipNet: "1.2.3.4/32"},
		{in: "1.2.3.4.", ipNet: "1.2.3.4/32"},
		{in: "10.1.2.3/8", ipNet: "10.0.0.0/8"},
		{in: "10.1.2.3/255.255.255.0", ipNet: "10.1.2.0/24"},
		{in: "10.0.0.0/255.255.255.0", ipNet: "10.0.0.0/24"},
		{in: "fe80::1/64", ipNet: "fe80::/64"},
		{in: "bad..com", rejected: "bad entry: bad..com"},
		{in: "-bad.com", rejected: "bad entry: -bad.com"},
		{in: "exa mple.com", rejected: "bad entry: exa mple.com"},
		{in: "https://example.com", rejected: "bad IP entry: https://example.com"},
		{in: "999.1.1.1", rejected: "bad IP entry: 999.1.1.1"},
		{in: "1.2.3.4/33", rejected: "bad IP entry: 1.2.3.4/33"},
		{in: "1.2.3.4/255.0.255.0", rejected: "bad IP entry: 1.2.3.4/255.0.255.0"},
		{in: "fe80::/255.255.255.0", rejected: "bad IP entry: fe80::/255.255.255.0"},
		// A mistyped address must not become a domain rule nothing matches,
		// and "+8"/"-0" must not become a prefix length.
		{in: "1.2.3.4.5", rejected: "bad IP entry: 1.2.3.4.5"},
		{in: "1.2.3", rejected: "bad IP entry: 1.2.3"},
		{in: "0x1.2.3.4", rejected: "bad IP entry: 0x1.2.3.4"},
		{in: "1.2.3.4/-0", rejected: "bad IP entry: 1.2.3.4/-0"},
		{in: "1.2.3.4/+8", rejected: "bad IP entry: 1.2.3.4/+8"},
		{in: "1e100.net", domain: "1e100.net"}, // digits first, a name all the same
	}
	for _, tc := range tests {
		domains, ips, rejected := Classify([]string{tc.in})
		switch {
		case tc.rejected != "":
			if len(rejected) != 1 || !strings.HasPrefix(rejected[0], tc.rejected) || len(domains)+len(ips) != 0 {
				t.Errorf("Classify(%q) = %q, %q, %q; want one rejection with prefix %q", tc.in, domains, ips, rejected, tc.rejected)
			}
		case len(rejected) != 0:
			t.Errorf("Classify(%q) rejected: %q", tc.in, rejected)
		case tc.domain != "" && (!reflect.DeepEqual(domains, []string{tc.domain}) || len(ips) != 0):
			t.Errorf("Classify(%q) = %q, %q; want domain %q", tc.in, domains, ips, tc.domain)
		case tc.ipNet != "" && (!reflect.DeepEqual(ips, []string{tc.ipNet}) || len(domains) != 0):
			t.Errorf("Classify(%q) = %q, %q; want network %q", tc.in, domains, ips, tc.ipNet)
		}
	}
}

func TestClassifySkipsBadEntries(t *testing.T) {
	// One typo must not cost the commands the rest of the list.
	domains, ips, rejected := Classify([]string{"a.example", "*typo", "1.2.3.4", "host/path"})
	if !reflect.DeepEqual(domains, []string{"a.example"}) || !reflect.DeepEqual(ips, []string{"1.2.3.4/32"}) || len(rejected) != 2 {
		t.Errorf("Classify = %q, %q, %q", domains, ips, rejected)
	}
}

func TestIsDomain(t *testing.T) {
	for host, want := range map[string]bool{
		"a.example": true, "API.Example.COM.": true, "1.2.3.4": false, "https://example.com": false,
		"bad!host.example": false, "bad..com": false, "example": true,
	} {
		if got := IsDomain(host); got != want {
			t.Errorf("IsDomain(%q) = %v", host, got)
		}
	}
}

func TestCovers(t *testing.T) {
	domains := []string{"somedomain.com", "typesafe.ai"}
	yes := []string{"somedomain.com", "www.somedomain.com", "api.somedomain.com", "SomeDomain.COM."}
	no := []string{"notsomedomain.com", "somedomain.com.evil.example", "typesafe.ai.evil.example", "somedomaincom"}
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
