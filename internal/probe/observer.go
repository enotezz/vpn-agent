package probe

import (
	"io"
	"time"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/outbound"
	"vpn-agent/internal/plugin"
)

// Observer is how servers and paths are measured. It is the contract of the
// kind observatory: a plugin of that kind carries one. What it measures
// through the router goes through the router's own inbounds — a measurement
// made around it would pass with a dead tunnel.
type Observer interface {
	Connect(s outbound.Server, samples int, timeout time.Duration) TCP
	ConnectAll(servers []outbound.Server, samples int, timeout time.Duration, workers int) map[string]TCP
	ThroughRouter(proxyAddr, rawURL string, timeout time.Duration, accept func(status int) bool) E2E
	Direct(rawURL string, timeout time.Duration, accept func(status int) bool) E2E
}

// TCPObserver measures the way the commands always have: handshakes to the
// server's endpoint, an HTTP request through the router's probe inbound or
// on the plain path. It is the default of its kind.
type TCPObserver struct{}

func (TCPObserver) Connect(s outbound.Server, samples int, timeout time.Duration) TCP {
	return Connect(s, samples, timeout)
}

func (TCPObserver) ConnectAll(servers []outbound.Server, samples int, timeout time.Duration, workers int) map[string]TCP {
	return ConnectAll(servers, samples, timeout, workers)
}

func (TCPObserver) ThroughRouter(proxyAddr, rawURL string, timeout time.Duration, accept func(status int) bool) E2E {
	return ThroughRouter(proxyAddr, rawURL, timeout, accept)
}

func (TCPObserver) Direct(rawURL string, timeout time.Duration, accept func(status int) bool) E2E {
	return Direct(rawURL, timeout, accept)
}

// ObserverFor returns the observer the live directory runs — the plugin of
// the kind observatory the owner turned on — and the TCP observer where there
// is none: no plugin, a plugin that is no observer, a registry nothing filled.
func ObserverFor(paths *appdir.Paths, stderr io.Writer) Observer {
	if m, ok := plugin.ReadActive(paths, stderr).Of(plugin.KindObservatory); ok {
		if o, ok := m.Impl.(Observer); ok {
			return o
		}
	}
	return TCPObserver{}
}
