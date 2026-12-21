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

// Parse returns the trimmed, comment-free lines of a hosts list.
func Parse(r io.Reader) ([]string, error) {
	var entries []string
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line, _, _ := strings.Cut(sc.Text(), "#")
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

// Classify splits entries into domain suffixes and IP networks, rejecting
// anything that is neither. A leading "*." means the same as the bare domain.
func Classify(entries []string) (domains, ips []string, err error) {
	for _, raw := range entries {
		e := strings.TrimPrefix(raw, "*.")
		addr, _, _ := strings.Cut(e, "/")
		if strings.Contains(addr, ":") || ipv4.MatchString(addr) {
			net, err := parseNetwork(e)
			if err != nil {
				return nil, nil, fmt.Errorf("bad IP entry: %s (%v)", raw, err)
			}
			ips = append(ips, net)
			continue
		}
		e = strings.TrimRight(strings.ToLower(e), ".")
		if !domain.MatchString(e) {
			return nil, nil, fmt.Errorf("bad entry: %s", raw)
		}
		domains = append(domains, e)
	}
	return domains, ips, nil
}

// Covers reports whether host falls under one of the domain suffixes: a domain
// matches itself and its subdomains, as xray's domain rule does.
func Covers(domains []string, host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, d := range domains {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

// parseNetwork is Python's ip_network(strict=False): host bits are masked off,
// a bare address gets a full-length prefix, and IPv4 accepts a dotted netmask.
func parseNetwork(s string) (string, error) {
	addr, prefix, hasPrefix := strings.Cut(s, "/")
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return "", err
	}
	bits := a.BitLen()
	if hasPrefix {
		if strings.Contains(prefix, ".") {
			if !a.Is4() {
				return "", errors.New("dotted netmask is IPv4 only")
			}
			bits, err = maskBits(prefix)
		} else {
			bits, err = strconv.Atoi(prefix)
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
