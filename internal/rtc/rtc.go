// Package rtc is the RTC capture: the UDP ports pf sends into the router's
// tun device, and the device and the pf ruleset that carry them. No
// application sends UDP through a system proxy, so this is the one way RTC
// traffic — STUN, TURN, the media of Discord and Zoom — reaches the router.
// The capture touches nothing else: no route and no resolver changes, only
// the packets to the listed ports are diverted.
package rtc

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
)

const (
	// File and StampFile are the live files of the capture: the ports, and
	// the pf rule last loaded — equal to what the ports build, it spares a
	// reload on every tick. Without a ports file nothing is captured.
	File      = "rtc"
	StampFile = "rtc.rule"

	// TunTag names the tun inbound of the router's config.
	TunTag = "tun-in"

	// TunName is fixed: the pf rule names the device, so every restart of
	// the router must bring back the same one.
	TunName = "utun941"

	// TunGateway is the device's own address on macOS. TunPeer is the other
	// end of the point-to-point link, the next hop pf routes to.
	TunGateway = "169.254.10.1/30"
	TunPeer    = "169.254.10.2"

	// Anchor is the pf ruleset the capture rule lives in. It sits under
	// com.apple on purpose: the system's main ruleset evaluates that anchor
	// with a wildcard (`anchor "com.apple/*"` in /etc/pf.conf), so the rule
	// is reached without rewriting the main ruleset.
	Anchor = "com.apple/com.enotezz.vpn-slice-rtc"

	// LanTable is the pf table of the destinations the rule leaves alone: a
	// private, link-local, loopback or multicast address is reached on the
	// local network or not at all, and the VPN target cannot serve it.
	LanTable = "vpn-slice-lan"
)

// maxLine bounds one entry; a longer line is an error, not a silently dropped tail.
const maxLine = 64 << 10

// Range is one destination port, or an inclusive range of them.
type Range struct {
	First, Last int
}

func (r Range) String() string {
	if r.First == r.Last {
		return strconv.Itoa(r.First)
	}
	return strconv.Itoa(r.First) + ":" + strconv.Itoa(r.Last)
}

// Ports are the captured destination ports: sorted, without overlaps.
type Ports []Range

// Enabled reports whether anything is captured.
func (p Ports) Enabled() bool { return len(p) > 0 }

// Rule is the pf rule that diverts the captured packets into the tun device.
// Outbound only: the replies come back through the device and take their
// normal path to the socket. The table line comes first: it is part of the
// rule, and so of the stamp the router compares it with.
func (p Ports) Rule() string {
	items := make([]string, len(p))
	for i, r := range p {
		items[i] = r.String()
	}
	return "table <" + LanTable + "> const { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 127.0.0.0/8, 224.0.0.0/4, 255.255.255.255 }\n" +
		"pass out quick route-to (" + TunName + " " + TunPeer + ") inet proto udp from any to ! <" + LanTable +
		"> port { " + strings.Join(items, ", ") + " } keep state\n"
}

// DeviceUp reports whether the tun device is there: xray creates it when it
// starts the inbound and it goes with the process. A rule without the device
// drops what it diverts, so the device is asked for before the rule loads.
func DeviceUp() bool {
	_, err := net.InterfaceByName(TunName)
	return err == nil
}

// Read returns the ports of the rtc file. A missing file is no capture and no
// error. A bad line comes back in rejected, with the reason, and is skipped:
// four commands rebuild from this list, and one typo must not stop all four.
// The caller prints the rejected entries.
func Read(path string) (ports Ports, rejected []string, err error) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("cannot read %s: %w", path, err)
	}
	defer f.Close()
	ports, rejected, err = Parse(f)
	if err != nil {
		return nil, nil, fmt.Errorf("cannot read %s: %w", path, err)
	}
	return ports, rejected, nil
}

// Parse returns the ports of an rtc list: one port or an inclusive range per
// line, `#` starts a comment. A UTF-8 BOM is dropped: an editor that leaves
// one must not turn the first entry into a port no rule knows.
func Parse(r io.Reader) (ports Ports, rejected []string, err error) {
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
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		span, err := parseRange(line)
		if err != nil {
			rejected = append(rejected, fmt.Sprintf("bad port entry: %s (%v)", line, err))
			continue
		}
		ports = append(ports, span)
	}
	return ports.normalize(), rejected, sc.Err()
}

func parseRange(s string) (Range, error) {
	first, last, isRange := strings.Cut(s, "-")
	a, err := parsePort(first)
	if err != nil {
		return Range{}, err
	}
	b := a
	if isRange {
		if b, err = parsePort(last); err != nil {
			return Range{}, err
		}
	}
	if a > b {
		return Range{}, errors.New("the range ends before it starts")
	}
	return Range{a, b}, nil
}

// parsePort takes decimal digits only: "+80" and "0x50" are not ports.
func parsePort(s string) (int, error) {
	if s == "" || !isDigits(s) {
		return 0, errors.New("not a port")
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 65535 {
		return 0, errors.New("port out of range 1-65535")
	}
	return n, nil
}

func isDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// normalize sorts the ranges and merges the ones that overlap or touch: the
// rule is then the same whatever order the file lists its ports in.
func (p Ports) normalize() Ports {
	slices.SortFunc(p, func(a, b Range) int {
		if a.First != b.First {
			return a.First - b.First
		}
		return a.Last - b.Last
	})
	var out Ports
	for _, r := range p {
		if n := len(out); n > 0 && out[n-1].Last+1 >= r.First {
			out[n-1].Last = max(out[n-1].Last, r.Last)
			continue
		}
		out = append(out, r)
	}
	return out
}
