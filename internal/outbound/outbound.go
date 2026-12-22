// Package outbound describes the vless server outbounds that server.json is
// made of.
package outbound

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
)

// ServerTagPrefix is shared by every server outbound, so the observatory
// and the balancer select them by prefix.
const ServerTagPrefix = "sova"

// Server is one vless outbound of server.json, kept verbatim so that xray gets
// exactly what the subscription carried.
type Server map[string]any

// Load reads server.json: a list of outbounds, or a single one. Every
// outbound must name its protocol, and a tag may name one server only: a
// duplicate would make every pin and every route ambiguous.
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
	seen := map[string]bool{}
	for _, s := range list {
		if protocol, _ := s["protocol"].(string); protocol == "" {
			return nil, fmt.Errorf("cannot read %s: an outbound without protocol", path)
		}
		if tag := s.Tag(); tag != "" {
			if seen[tag] {
				return nil, fmt.Errorf("cannot read %s: tag %s names two servers", path, tag)
			}
			seen[tag] = true
		}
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

// Identity is what makes a server itself regardless of its address and tag:
// a digest of the outbound with both removed. The subscription renumbers
// tags and the panel rotates addresses; a pin remembers the identity of the
// server it chose and lets go of its tag once the tag names somebody else.
func Identity(s Server) string {
	if s == nil {
		return ""
	}
	m := maps.Clone(s)
	delete(m, "tag")
	if settings, ok := m["settings"].(map[string]any); ok {
		copied := maps.Clone(settings)
		if vnext, ok := settings["vnext"].([]any); ok {
			hosts := slices.Clone(vnext)
			for i, v := range hosts {
				if host, ok := v.(map[string]any); ok {
					host = maps.Clone(host)
					delete(host, "address")
					hosts[i] = host
				}
			}
			copied["vnext"] = hosts
		}
		m["settings"] = copied
	}
	data, err := json.Marshal(m) // map keys come out sorted: the digest does not depend on key order
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:8])
}

// Secrets lists the values of the outbound that must never reach a log: the
// user ids and passwords, the reality keys.
func Secrets(s Server) []string {
	var out []string
	var walk func(v any)
	walk = func(v any) {
		switch v := v.(type) {
		case map[string]any:
			for key, value := range v {
				switch key {
				case "id", "password", "publicKey", "shortId", "privateKey":
					if s, ok := value.(string); ok && len(s) >= 4 {
						out = append(out, s)
					}
				default:
					walk(value)
				}
			}
		case []any:
			for _, item := range v {
				walk(item)
			}
		}
	}
	walk(map[string]any(s)) // the named type does not match the map[string]any case
	return out
}

// Country decodes the tag that subscription assigns: sova-de-2 means "de".
// Anything outside that scheme yields "".
func Country(tag string) string {
	rest, ok := strings.CutPrefix(tag, ServerTagPrefix+"-")
	if !ok {
		return ""
	}
	if base, num, found := strings.Cut(rest, "-"); found && isDigits(num) {
		return base
	}
	return rest
}

// ByTag returns the server with this tag, nil when there is none.
func ByTag(servers []Server, tag string) Server {
	if i := slices.IndexFunc(servers, func(s Server) bool { return s.Tag() == tag }); i >= 0 {
		return servers[i]
	}
	return nil
}

// HasTag reports whether the list carries an outbound with this tag.
func HasTag(servers []Server, tag string) bool { return ByTag(servers, tag) != nil }

// HasServer reports whether the list carries a server with this tag and this
// identity. An empty identity is "not recorded": the tag alone decides, as
// it did before identities were kept.
func HasServer(servers []Server, tag, identity string) bool {
	s := ByTag(servers, tag)
	return s != nil && (identity == "" || Identity(s) == identity)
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
