// Package devplane is an in-memory WireGuard dataplane for local development.
//
// It exists so the control plane, the agent protocol and the desktop client can
// be exercised on a machine that is not an Ubuntu gateway. Nothing in this
// package touches the host: no interface is created, no address is routed, no
// nftables rule is written and no traffic is tunnelled. Everything around it
// (mutual TLS, the HMAC signature, peer validation and capacity accounting)
// stays real, so the control plane cannot tell the difference.
package devplane

import (
	"context"
	"encoding/base64"
	"errors"
	"sync"

	"github.com/aegisvpn/gateway-agent/internal/wg"
)

// Device keeps peers in memory instead of programming an interface.
type Device struct {
	publicKey string
	mu        sync.Mutex
	peers     map[string]wg.Peer
}

// NewDevice rejects anything that is not a 32-byte WireGuard public key so a
// mistyped environment variable fails at startup instead of at the first health
// poll.
func NewDevice(publicKey string) (*Device, error) {
	raw, err := base64.StdEncoding.DecodeString(publicKey)
	if err != nil || len(raw) != 32 {
		return nil, errors.New("AGENT_DEV_PUBLIC_KEY must be a 32-byte base64 WireGuard public key")
	}
	return &Device{publicKey: publicKey, peers: make(map[string]wg.Peer)}, nil
}

func (d *Device) PublicKey(context.Context) (string, error) { return d.publicKey, nil }

func (d *Device) Peers(context.Context) ([]wg.Peer, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]wg.Peer, 0, len(d.peers))
	for _, p := range d.peers {
		out = append(out, p)
	}
	return out, nil
}

func (d *Device) SetPeer(_ context.Context, spec wg.PeerSpec) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.peers[spec.PublicKey] = wg.Peer{
		PublicKey:  spec.PublicKey,
		AllowedIPs: spec.AllowedIP + "/32",
	}
	return nil
}

func (d *Device) RemovePeer(_ context.Context, publicKey string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.peers, publicKey)
	return nil
}

// Checker reports a healthy gateway without inspecting a host. Network checks
// are answered true because the dev gateway has no interface, firewall or DNS
// service to inspect; load is the share of peer capacity in use.
type Checker struct {
	device   *Device
	maxPeers int
}

func NewChecker(device *Device, maxPeers int) *Checker {
	return &Checker{device: device, maxPeers: maxPeers}
}

func (c *Checker) InterfaceUp(context.Context, string) bool    { return true }
func (c *Checker) IPForwarding() bool                          { return true }
func (c *Checker) FirewallLoaded(context.Context, string) bool { return true }
func (c *Checker) ServiceActive(context.Context, string) bool  { return true }

func (c *Checker) CPUPercent() int {
	if c.maxPeers <= 0 {
		return 0
	}
	peers, err := c.device.Peers(context.Background())
	if err != nil {
		return 0
	}
	pct := len(peers) * 100 / c.maxPeers
	if pct > 100 {
		pct = 100
	}
	return pct
}
