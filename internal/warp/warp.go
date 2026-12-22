// Package warp keeps the Cloudflare WARP device of the router: a WireGuard
// tunnel whose exit is inside Cloudflare's own network. Sites behind
// Cloudflare whose WAF refuses the datacenter addresses of VPN servers —
// medium.com answers them with its "you have been blocked" page — admit the
// WARP egress. The WARP endpoints are unreachable from here directly, so the
// tunnel rides the pinned server: the outbound dials its endpoint through
// that server's outbound (sockopt.dialerProxy), and there is no tunnel while
// the router is on the balancer.
//
// The device is anonymous: Register generates the key pair on this machine
// and sends Cloudflare the public key only — no account, no name. The
// profile (warp.json) carries the private key: 0600, and never a log.
package warp

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"vpn-agent/internal/appdir"
)

// Tag names the WARP outbound in the config; a domain pin names it too.
const Tag = "warp"

// apiURL is Cloudflare's WARP registration endpoint; tests re-point it.
var apiURL = "https://api.cloudflareclient.com/v0a2158/reg"

const (
	registerTimeout = 20 * time.Second

	// endpointHost is WARP's WireGuard endpoint, anycast: the pinned server
	// resolves it to the PoP nearest to itself.
	endpointHost = "engage.cloudflareclient.com"
	endpointPort = "2408"

	// mtu is the tunnel's: 1280, as the WARP client's own profile has it —
	// the tunnel rides another tunnel, and the outer leg may be IPv6.
	mtu = 1280

	// keepAlive keeps the relay's UDP mapping and the session warm, so the
	// first request after an idle hour does not pay for a handshake.
	keepAlive = 25
)

// Profile is warp.json: the WireGuard side of the device.
type Profile struct {
	PrivateKey   string   `json:"privateKey"` // base64, X25519
	Address      []string `json:"address"`    // the device's addresses in the tunnel, with their prefixes
	PeerKey      string   `json:"peerKey"`    // WARP's public key
	PresharedKey string   `json:"presharedKey,omitempty"`
	Endpoint     string   `json:"endpoint"` // host:port
	Reserved     []int    `json:"reserved"` // the three header bytes that carry the device id
	Since        string   `json:"since"`    // RFC 3339, the registration
}

// Load reads warp.json. A missing file is no profile (nil, nil); an
// unreadable or incomplete one is an error — the caller decides what to do
// without the exit.
func Load(path string) (*Profile, error) {
	p := &Profile{}
	found, err := appdir.ReadJSON(path, p)
	if err != nil {
		return nil, fmt.Errorf("cannot read %s: %w", path, err)
	}
	if !found {
		return nil, nil
	}
	if err := p.complete(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return p, nil
}

// Save replaces warp.json atomically, readable by the owner only: the
// private key is the device.
func (p *Profile) Save(path string) error { return appdir.WriteJSON(path, p, 0o600) }

// complete reports whether the profile carries everything the tunnel needs.
func (p *Profile) complete() error {
	switch {
	case p.PrivateKey == "" || p.PeerKey == "" || p.Endpoint == "":
		return errors.New("not a WARP profile: privateKey, peerKey and endpoint are required")
	case len(p.Address) == 0:
		return errors.New("not a WARP profile: no address")
	case len(p.Reserved) != 3:
		return errors.New("not a WARP profile: reserved must be three bytes")
	}
	if _, _, err := net.SplitHostPort(p.Endpoint); err != nil {
		return errors.New("not a WARP profile: endpoint must be host:port")
	}
	return nil
}

// Outbound renders the xray outbound of the tunnel, dialed through the
// outbound via: a server's tag, never a balancer's.
func (p *Profile) Outbound(via string) map[string]any {
	peer := map[string]any{
		"publicKey":  p.PeerKey,
		"endpoint":   p.Endpoint,
		"allowedIPs": []string{"0.0.0.0/0", "::/0"},
		"keepAlive":  keepAlive,
	}
	if p.PresharedKey != "" {
		peer["preSharedKey"] = p.PresharedKey
	}
	return map[string]any{
		"tag":      Tag,
		"protocol": "wireguard",
		"settings": map[string]any{
			"secretKey": p.PrivateKey,
			"address":   p.Address,
			"peers":     []any{peer},
			"reserved":  p.Reserved,
			"mtu":       mtu,
		},
		"streamSettings": map[string]any{"sockopt": map[string]any{"dialerProxy": via}},
	}
}

// Secrets are the profile's values that must never reach a log: xray's
// diagnosis of a rejected config may quote them.
func (p *Profile) Secrets() []string {
	var out []string
	for _, s := range []string{p.PrivateKey, p.PresharedKey} {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

// registration is the part of Cloudflare's answer the tunnel is built from.
type registration struct {
	Config struct {
		ClientID  string `json:"client_id"`
		Interface struct {
			Addresses struct {
				V4 string `json:"v4"`
				V6 string `json:"v6"`
			} `json:"addresses"`
		} `json:"interface"`
		Peers []struct {
			PublicKey    string `json:"public_key"`
			PresharedKey string `json:"pre_shared_key"`
			Endpoint     struct {
				Host string `json:"host"`
			} `json:"endpoint"`
		} `json:"peers"`
	} `json:"config"`
}

// Register creates a new WARP device and returns its profile. The request
// goes through proxy, an http proxy URL: the registration API answers
// nowhere from here directly, and the router's probe inbound rides the VPN.
// Nothing of the answer but the profile is kept: the access token Cloudflare
// hands out is not needed for the tunnel, and reaches neither a disk nor an
// error.
func Register(ctx context.Context, proxy string) (*Profile, error) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(map[string]string{
		"key": base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()),
		"tos": time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		// The fields the official client sends; empty is what wgcf sends.
		"install_id": "", "fcm_token": "", "model": "PC", "multiple_device_class": "", "locale": "en_US",
	})
	if err != nil {
		return nil, err
	}
	proxyURL, err := url.Parse(proxy)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, apiURL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json; charset=UTF-8")
	req.Header.Set("CF-Client-Version", "a-6.3-1923")
	req.Header.Set("User-Agent", "okhttp/3.12.1")
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   registerTimeout,
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil, err
	}
	// The body carries the access token: it is reported by its status only.
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("cloudflare answered %d to the registration", resp.StatusCode)
	}
	var r registration
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, errors.New("cloudflare's registration answer is not understood")
	}
	reserved, err := base64.StdEncoding.DecodeString(r.Config.ClientID)
	if err != nil || len(reserved) < 3 || len(r.Config.Peers) == 0 {
		return nil, errors.New("cloudflare's registration answer is not understood")
	}
	// Cloudflare names the endpoint with its port; a bare host — or none —
	// gets WARP's own.
	host := r.Config.Peers[0].Endpoint.Host
	if host == "" {
		host = endpointHost
	}
	endpoint := host
	if _, _, err := net.SplitHostPort(endpoint); err != nil {
		endpoint = net.JoinHostPort(host, endpointPort)
	}
	var address []string
	if v4 := r.Config.Interface.Addresses.V4; v4 != "" {
		address = append(address, v4+"/32")
	}
	if v6 := r.Config.Interface.Addresses.V6; v6 != "" {
		address = append(address, v6+"/128")
	}
	p := &Profile{
		PrivateKey:   base64.StdEncoding.EncodeToString(key.Bytes()),
		Address:      address,
		PeerKey:      r.Config.Peers[0].PublicKey,
		PresharedKey: r.Config.Peers[0].PresharedKey,
		Endpoint:     endpoint,
		Reserved:     []int{int(reserved[0]), int(reserved[1]), int(reserved[2])},
		Since:        time.Now().UTC().Format(time.RFC3339),
	}
	if err := p.complete(); err != nil {
		return nil, errors.New("cloudflare's registration answer is incomplete")
	}
	return p, nil
}
