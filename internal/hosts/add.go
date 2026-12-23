package hosts

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"vpn-agent/internal/config"
)

// Add returns the hosts list with the entries added above the managed
// section of vpn-sense, each with the day it was added and the mark of the
// adding command (vpnctl by default): one site, one line, clearable by date
// like the section is. An
// entry the list already carries — exactly, or as a subdomain of a listed
// domain, the way xray's domain rule matches — is not written again and
// comes back in present. An argument the parser does not take (a URL, a
// path, a mistyped address) is an error and nothing is built; an argument
// seen twice in one call is added once. next is the file to write; when
// nothing is added it is the text as it came.
func Add(text string, now time.Time, entries ...string) (next string, added, present []string, err error) {
	var pending, bad []string
	for _, raw := range entries {
		e := strings.TrimSpace(raw)
		domains, ips, rejected := Classify([]string{e})
		if len(rejected) > 0 {
			bad = append(bad, raw)
			continue
		}
		norm := e
		if len(domains) == 1 {
			norm = domains[0]
		} else {
			norm = ips[0]
		}
		if !slices.Contains(pending, norm) {
			pending = append(pending, norm)
		}
	}
	if len(bad) > 0 {
		return "", nil, nil, fmt.Errorf("не домен и не адрес: %s", strings.Join(bad, ", "))
	}
	if len(pending) == 0 {
		return text, nil, nil, nil
	}
	existing, err := Parse(strings.NewReader(text))
	if err != nil {
		return "", nil, nil, err
	}
	listed, ipNets, _ := Classify(existing)
	for _, e := range pending {
		if Covers(listed, e) || slices.Contains(ipNets, e) {
			present = append(present, e)
			continue
		}
		added = append(added, e)
	}
	if len(added) == 0 {
		return text, nil, present, nil
	}
	manual, auto := SplitAt(text)
	var b strings.Builder
	b.WriteString(strings.TrimRight(manual, "\n"))
	for _, e := range added {
		if b.Len() > 0 {
			b.WriteString("\n")
		}
		b.WriteString(e + " # " + config.Get().Hosts.AddedBy + " " + now.Format("2006-01-02"))
	}
	b.WriteString("\n")
	b.WriteString(auto)
	return b.String(), added, present, nil
}
