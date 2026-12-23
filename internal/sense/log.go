package sense

import (
	"bufio"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"vpn-agent/internal/config"
)

// acceptedLine matches the accepted destination of an xray access log line.
// The http inbound logs CONNECT targets with a "//" prefix and names the
// route as "[inbound -> outbound]", the socks one without either; the
// outbound tag is irrelevant here, the hosts filter comes later:
//
//	2026/12/21 22:44:22.964007 from 127.0.0.1:51344 accepted //www.example.com:443 [http-in -> direct]
//	2026/12/22 10:03:00 127.0.0.1:51784 accepted tcp:www.example.com:443 [socks-in -> direct]
//
// The pattern is sense.journal_pattern; the read buffer of one line is
// sense.max_line — a longer line is corrupt, not a destination, and is
// dropped whole.

// parseLog counts the destinations the router accepted, keyed by host. IP
// literals are not counted: sense can only flip domains. A line longer than
// the buffer is dropped wholesale, not fatal: one corrupt line must not
// stop the whole run.
func parseLog(r io.Reader) (map[string]int, error) {
	hits := map[string]int{}
	s := config.Get().Sense
	accepted := regexp.MustCompile(s.JournalPattern)
	br := bufio.NewReaderSize(r, s.MaxLine)
	for {
		frag, err := br.ReadSlice('\n')
		switch {
		case err == bufio.ErrBufferFull:
			// Строка длиннее буфера: дочитываем до конца строки, выкидывая.
			for err == bufio.ErrBufferFull {
				_, err = br.ReadSlice('\n')
			}
			if err == io.EOF {
				return hits, nil
			}
			if err != nil {
				return hits, err
			}
		case err == io.EOF:
			countLine(hits, frag, accepted)
			return hits, nil
		case err != nil:
			return hits, err
		default:
			countLine(hits, frag, accepted)
		}
	}
}

// countLine counts the host of one accepted line, if the line is one. A line
// of probe-in counts like any other: it is the front carrying a request the
// direct path did not serve, and a host that rides the VPN target leaves no
// other line — its visits must still gather into a candidate.
func countLine(hits map[string]int, line []byte, accepted *regexp.Regexp) {
	if m := accepted.FindSubmatch(line); m != nil {
		if host := normalHost(string(m[1])); host != "" {
			hits[host]++
		}
	}
}

// readJournal counts the destinations of the router's access log. A missing
// log (a fresh install) is an empty journal, not an error. The counts reset
// when launchd rotates an oversized log; a borderline candidate just takes
// longer to gather sense.min_hits again.
func readJournal(path string) (map[string]int, error) {
	f, err := openOptional(path)
	if err != nil {
		return nil, err
	}
	if f == nil {
		return map[string]int{}, nil
	}
	defer f.Close()
	hits, err := parseLog(f)
	if err != nil {
		return nil, fmt.Errorf("cannot read %s: %w", path, err)
	}
	return hits, nil
}

// normalHost lowercases a host and strips the trailing dot; it returns ""
// for IP literals and other names sense must not probe.
func normalHost(host string) string {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return ""
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return ""
	}
	return host
}

// private reports whether host cannot be a public destination: an IP literal,
// a single label, a machine-local suffix, or a name RFC 6761 reserves —
// *.localhost, *.test, *.invalid and the like resolve nowhere, on either
// path, and a probe of one is a wasted slot. The suffixes are
// sense.private_tlds.
func private(host string, tlds []string) bool {
	if _, err := netip.ParseAddr(host); err == nil {
		return true
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return true
	}
	return slices.Contains(tlds, labels[len(labels)-1])
}
