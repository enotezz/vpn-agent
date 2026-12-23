package subscription

import (
	"context"
	"fmt"
	"io"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/outbound"
	"vpn-agent/internal/plugin"
)

// Source is where the server list comes from. It is the contract of the kind
// subscription: a plugin of that kind carries one.
type Source interface {
	// Fetch reads the source — the panel over the network, a file of the
	// owner's — and leaves the reading of it to Parse.
	Fetch(ctx context.Context, paths *appdir.Paths) ([]byte, error)
	Parse(data []byte) ([]outbound.Server, error)
	// Rotates says whether the source puts the same servers behind other
	// addresses from time to time: a panel does, and a rotation waits for
	// its weekly window; the owner's hand does not, and a change applies at
	// once.
	Rotates() bool
}

// SOVA is the subscription panel behind sub-url: vless links, asked for with
// the name of the machine. It is the default of its kind.
type SOVA struct {
	hardwareID func() (string, error) // what names the machine to the panel; nil is HardwareID — a test names its own
}

// Fetch asks the panel for the subscription. The error carries neither the
// URL nor the token in it.
func (s SOVA) Fetch(_ context.Context, paths *appdir.Paths) ([]byte, error) {
	sub, err := ReadSubURL(paths.SubURL)
	if err != nil {
		return nil, err
	}
	hwid, err := s.hardwareIDOf()()
	if err != nil {
		return nil, err
	}
	body, err := Fetch(sub, hwid)
	if err != nil {
		return nil, fmt.Errorf("запрос подписки не удался: %w", err)
	}
	return body, nil
}

func (s SOVA) hardwareIDOf() func() (string, error) {
	if s.hardwareID != nil {
		return s.hardwareID
	}
	return HardwareID
}

// Parse reads the panel's answer into the server list.
func (SOVA) Parse(data []byte) ([]outbound.Server, error) { return Parse(data) }

// Rotates: the panel resolves some hostnames to a rotating pool.
func (SOVA) Rotates() bool { return true }

// SourceFor returns the source the live directory runs — the plugin of the
// kind subscription the owner turned on — and SOVA where there is none: no
// plugin, a plugin that is no source, a registry nothing filled.
func SourceFor(paths *appdir.Paths, stderr io.Writer) Source {
	if m, ok := plugin.ReadActive(paths, stderr).Of(plugin.KindSource); ok {
		if s, ok := m.Impl.(Source); ok {
			return s
		}
	}
	return SOVA{}
}
