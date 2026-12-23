package jev

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/config"
	"vpn-agent/internal/selector"
)

// instructions is the one question asked of Jev.
const instructions = "Which of these VPN servers should be the single active server? They are already the fastest by measurement; weigh the priorities of the state against each server's country, transport, connect failures and history, and prefer a clean history over a few milliseconds. A currently active server whose end_to_end check failed is a poor choice."

// Decider is Jev as a plugin of the kind select-server: the override the
// owner turns on with `vpnctl plugins use`. It reads its key and its
// endpoint from the live directory when a decision is asked for — a tick
// that runs on the default decider needs neither — and goes through the
// router like any other host of the list: the endpoint answers 451 outside
// its regions, and a launchd agent has no shell proxy settings.
type Decider struct{}

// Name is what the log calls the decider.
func (Decider) Name() string { return "Jev" }

// Decide asks Jev which of the options to pin.
func (Decider) Decide(ctx context.Context, r selector.Request) (selector.Decision, error) {
	key, err := APIKey(r.Paths)
	if err != nil {
		return selector.Decision{}, err
	}
	base, err := BaseURL(r.Paths)
	if err != nil {
		return selector.Decision{}, err
	}
	// No proxy named is a direct call; the tick names the router's.
	transport := &http.Transport{}
	if r.Proxy != "" {
		proxy, err := url.Parse(r.Proxy)
		if err != nil {
			return selector.Decision{}, err
		}
		transport.Proxy = http.ProxyURL(proxy)
	}
	state, criteria := selector.Criteria(r)
	client := &Client{
		BaseURL: base, APIKey: key,
		HTTP: &http.Client{Timeout: Timeout, Transport: transport},
	}
	choice, err := client.Choose(ctx, state, instructions, criteria)
	if err != nil {
		return selector.Decision{}, err
	}
	return selector.Decision{Tag: choice.Choice, Confidence: choice.Confidence, Probabilities: choice.Probabilities}, nil
}

// APIKey comes from the environment first, then from the live directory: a
// launchd agent has no shell environment. The error names the file, never a
// key.
func APIKey(paths *appdir.Paths) (string, error) {
	if key := strings.TrimSpace(os.Getenv("TYPESAFE_API_KEY")); key != "" {
		return key, nil
	}
	data, err := os.ReadFile(paths.APIKey)
	if err == nil {
		if key := strings.TrimSpace(string(data)); key != "" {
			return key, nil
		}
	}
	return "", fmt.Errorf("нет ключа TypeSafe AI: задайте TYPESAFE_API_KEY или создайте %s", paths.APIKey)
}

// BaseURL is the Jev endpoint: what a sandbox named in the environment
// (VPN_SLICE_JEV_URL, config.SandboxValue), else the live jev-url file — a
// link, so it never lands in git; etc/jev-url.example is the shape of it.
func BaseURL(paths *appdir.Paths) (string, error) {
	if base, ok := config.SandboxValue("VPN_SLICE_JEV_URL"); ok {
		return base, nil
	}
	base, err := appdir.ReadTrimmed(paths.JevURL)
	if err != nil {
		return "", fmt.Errorf("нет адреса Jev (файл %s): %w — скопируйте туда etc/jev-url.example и впишите endpoint", paths.JevURL, err)
	}
	return base, nil
}
