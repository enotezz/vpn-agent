// Package outbound describes the vless server outbounds that server.json is
// made of.
package outbound

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
)

// Server is one vless outbound of server.json, kept verbatim so that xray gets
// exactly what the subscription carried.
type Server map[string]any

// Load reads server.json: a list of outbounds, or a single one.
func Load(path string) ([]Server, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read %s: %w", path, err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber() // numbers stay as written
	var raw any
	if err := dec.Decode(&raw); err != nil {
		return nil, fmt.Errorf("cannot read %s: %w", path, err)
	}
	var list []Server
	switch v := raw.(type) {
	case []any:
		for _, item := range v {
			s, ok := item.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("cannot read %s: not a list of outbounds", path)
			}
			list = append(list, Server(s))
		}
	case map[string]any:
		list = []Server{Server(v)}
	default:
		return nil, fmt.Errorf("cannot read %s: not a list of outbounds", path)
	}
	if len(list) == 0 {
		return nil, fmt.Errorf("no servers in %s: run sub-update", path)
	}
	return list, nil
}

// Tag is the outbound's name inside the config.
func (s Server) Tag() string { return stringAt(s, "tag") }

// Endpoint returns the address and port the outbound dials, both as strings; a
// missing or zero port is "".
func (s Server) Endpoint() (addr, port string) {
	vnext, _ := ValueAt(s, "settings", "vnext").([]any)
	if len(vnext) == 0 {
		return "", ""
	}
	first, _ := vnext[0].(map[string]any)
	addr, _ = first["address"].(string)
	switch p := first["port"].(type) {
	case json.Number:
		if p.String() != "0" {
			port = p.String()
		}
	case string:
		port = p
	}
	return addr, port
}

// Network and Security are the transport of the stream settings.
func (s Server) Network() string  { return stringAt(s, "streamSettings", "network") }
func (s Server) Security() string { return stringAt(s, "streamSettings", "security") }

// MuxEnabled reports whether the outbound multiplexes its connections.
func (s Server) MuxEnabled() bool { return ValueAt(s, "mux", "enabled") == true }

// Country decodes the tag that subscription assigns: sova-de-2 means "de".
// Anything outside that scheme yields "".
func Country(tag string) string {
	rest, ok := strings.CutPrefix(tag, "sova-")
	if !ok {
		return ""
	}
	if base, num, found := strings.Cut(rest, "-"); found && isDigits(num) {
		return base
	}
	return rest
}

// HasTag reports whether the list carries an outbound with this tag.
func HasTag(servers []Server, tag string) bool {
	return slices.ContainsFunc(servers, func(s Server) bool { return s.Tag() == tag })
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

// ValueAt returns the value at a path of nested objects, nil when missing.
func ValueAt(m map[string]any, path ...string) any {
	var v any = m
	for _, key := range path {
		obj, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = obj[key]
	}
	return v
}

// stringAt is ValueAt for strings: "" when the value is missing or not a string.
func stringAt(m map[string]any, path ...string) string {
	s, _ := ValueAt(m, path...).(string)
	return s
}
