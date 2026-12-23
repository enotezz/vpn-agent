package selector

import (
	"context"
	"errors"
	"io"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/outbound"
	"vpn-agent/internal/pin"
	"vpn-agent/internal/plugin"
	"vpn-agent/internal/probe"
)

// Request is what a decider is asked: the live directory and the router's
// proxy — a decider that calls a model goes through the router, like any
// other host of the list —, the current pin with its end-to-end result, the
// user's policy, and the options with their measurements and history. The
// options are the shortlist, best measured first, without a current server
// that turned out unhealthy. Tags and numbers: no address, no credential.
type Request struct {
	Paths   *appdir.Paths
	Proxy   string
	Current string
	E2E     probe.E2E
	Policy  string
	Options []outbound.Server
	Metrics map[string]probe.TCP
	State   *pin.State
}

// Decision is a decider's answer: the tag to pin and, where the decider
// weighs its options, the confidence and the distribution it weighed.
type Decision struct {
	Tag           string
	Confidence    float64
	Probabilities map[string]float64
}

// Decider chooses the server to pin among the options of a request. It is
// the contract of the kind select-server: a plugin of that kind carries one.
// A decider is asked only while there is no healthy pin — a healthy pin is
// replaced by a measured failure alone — and only about the shortlist.
type Decider interface {
	Name() string
	Decide(ctx context.Context, r Request) (Decision, error)
}

// DefaultDecider ranks by the parameters alone: the shortlist comes best
// measured first, and its leader is the decision. It reads nothing, goes
// nowhere and cannot fail.
type DefaultDecider struct{}

func (DefaultDecider) Name() string { return "по параметрам" }

func (DefaultDecider) Decide(_ context.Context, r Request) (Decision, error) {
	if len(r.Options) == 0 {
		return Decision{}, errors.New("нет вариантов")
	}
	return Decision{Tag: r.Options[0].Tag()}, nil
}

// DeciderFor returns the decider the live directory runs — the plugin of the
// kind select-server the owner turned on — and the built-in default where
// there is none: no plugin, a plugin that is no decider, a registry nothing
// filled. A tick never fails over the choice of a decider.
func DeciderFor(paths *appdir.Paths, stderr io.Writer) Decider {
	if m, ok := plugin.ReadActive(paths, stderr).Of(plugin.KindDecider); ok {
		if d, ok := m.Impl.(Decider); ok {
			return d
		}
	}
	return DefaultDecider{}
}

// Criteria is what a decider that asks a model sends: the state — the
// user's policy, the current pin and its end-to-end result, the meaning of
// the numbers — and every option by tag, country, a transport and a
// security name off the known lists, and measurements. An allowlist
// (TestCriteriaAreAnAllowlist): nothing a provider wrote gets through as it
// is, and no address or credential is in it.
func Criteria(r Request) (state, criteria map[string]any) {
	return buildState(r.Current, r.E2E, r.Policy), buildCriteria(r.Options, r.Metrics, r.State)
}
