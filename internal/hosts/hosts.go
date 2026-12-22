// Package hosts parses the hosts list: the targets that go through the VPN.
package hosts

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// maxLine bounds one entry; a longer line is an error, not a silently dropped tail.
const maxLine = 64 << 10

// Read returns the trimmed, comment-free lines of the hosts file.
func Read(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read %s: %w", path, err)
	}
	defer f.Close()
	entries, err := Parse(f)
	if err != nil {
		return nil, fmt.Errorf("cannot read %s: %w", path, err)
	}
	return entries, nil
}

// Parse returns the trimmed, comment-free lines of a hosts list. A UTF-8 BOM
// is dropped: an editor that leaves one must not turn the first entry into
// a name no resolver knows.
func Parse(r io.Reader) ([]string, error) {
	var entries []string
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, maxLine), maxLine)
	first := true
	for sc.Scan() {
		line := sc.Text()
		if first {
			line = strings.TrimPrefix(line, "\uFEFF")
			first = false
		}
		line, _, _ = strings.Cut(line, "#")
		if line = strings.TrimSpace(line); line != "" {
			entries = append(entries, line)
		}
	}
	return entries, sc.Err()
}

var (
	ipv4   = regexp.MustCompile(`^\d{1,3}(\.\d{1,3}){3}$`)
	domain = regexp.MustCompile(`^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?)*$`)
)

// Classify splits entries into domain suffixes and IP networks. An entry
// that is neither comes back in rejected, with the reason, and is skipped:
// four commands rebuild the config from this list, and one typo must not
// stop all four. The caller prints the rejected entries.
func Classify(entries []string) (domains, ips, rejected []string) {
	for _, raw := range entries {
		e := strings.TrimPrefix(raw, "*.")
		addr, prefix, hasPrefix := strings.Cut(e, "/")
		if ipLike(addr) {
			net, err := parseNetwork(strings.TrimRight(addr, "."), prefix, hasPrefix)
			if err != nil {
				rejected = append(rejected, fmt.Sprintf("bad IP entry: %s (%v)", raw, err))
				continue
			}
			ips = append(ips, net)
			continue
		}
		e = strings.TrimRight(strings.ToLower(e), ".")
		if !domain.MatchString(e) {
			rejected = append(rejected, "bad entry: "+raw)
			continue
		}
		domains = append(domains, e)
	}
	return domains, ips, rejected
}

// IsDomain reports whether host is a name the hosts list can carry as a
// domain rule: a public-looking DNS name, not an IP, not a URL.
func IsDomain(host string) bool {
	domains, _, rejected := Classify([]string{host})
	return len(rejected) == 0 && len(domains) == 1 && domains[0] == strings.ToLower(strings.TrimRight(host, "."))
}

// ipLike reports whether an entry can only have been meant as an IP address:
// it has a colon (IPv6), or its last label is all digits (a dotted quad, also
// when mistyped: 1.2.3, 1.2.3.4.5, 0x1.2.3.4). Such an entry that fails to
// parse is rejected instead of becoming a domain rule nothing matches. A name
// that merely starts with digits (1e100.net) stays a name.
func ipLike(addr string) bool {
	if strings.Contains(addr, ":") {
		return true
	}
	if addr == "" {
		return false
	}
	addr = strings.TrimRight(addr, ".")
	return isDigits(addr[strings.LastIndex(addr, ".")+1:])
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// Covers reports whether host falls under one of the domain suffixes: a domain
// matches itself and its subdomains, as xray's domain rule does.
func Covers(domains []string, host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	return slices.ContainsFunc(domains, func(d string) bool {
		return host == d || strings.HasSuffix(host, "."+d)
	})
}

// parseNetwork is Python's ip_network(strict=False): host bits are masked off,
// a bare address gets a full-length prefix, and IPv4 accepts a dotted netmask.
// A prefix length is decimal digits only: "+8" and "-0" are not lengths.
func parseNetwork(addr, prefix string, hasPrefix bool) (string, error) {
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return "", err
	}
	bits := a.BitLen()
	if hasPrefix {
		switch {
		case strings.Contains(prefix, "."):
			if !a.Is4() {
				return "", errors.New("dotted netmask is IPv4 only")
			}
			bits, err = maskBits(prefix)
		case isDigits(prefix):
			bits, err = strconv.Atoi(prefix)
		default:
			err = errors.New("not a prefix length")
		}
		if err != nil {
			return "", err
		}
		if bits < 0 || bits > a.BitLen() {
			return "", fmt.Errorf("prefix length %d out of range for %s", bits, a)
		}
	}
	return netip.PrefixFrom(a, bits).Masked().String(), nil
}

// maskBits converts a dotted netmask into a prefix length; anything but a run
// of leading ones is not a netmask.
func maskBits(mask string) (int, error) {
	m, err := netip.ParseAddr(mask)
	if err != nil || !m.Is4() {
		return 0, fmt.Errorf("%q is not a valid netmask", mask)
	}
	octets := m.As4()
	v := binary.BigEndian.Uint32(octets[:])
	if inverted := ^v; inverted&(inverted+1) != 0 {
		return 0, fmt.Errorf("%q is not a valid netmask", mask)
	}
	return bits.OnesCount32(v), nil
}
