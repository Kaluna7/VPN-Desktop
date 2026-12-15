package devplane

import (
	"context"
	"encoding/base64"
	"testing"

	"github.com/aegisvpn/gateway-agent/internal/wg"
)

func peerSpec(publicKey, allowedIP string) wg.PeerSpec {
	return wg.PeerSpec{PublicKey: publicKey, AllowedIP: allowedIP, PresharedKey: key(99), Description: "dev client"}
}

func key(b byte) string {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = b
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func TestNewDeviceValidatesKey(t *testing.T) {
	if _, err := NewDevice("not-a-key"); err == nil {
		t.Fatal("expected a malformed public key to be rejected")
	}
	if _, err := NewDevice(base64.StdEncoding.EncodeToString([]byte("short"))); err == nil {
		t.Fatal("expected a short public key to be rejected")
	}
	dev, err := NewDevice(key(7))
	if err != nil {
		t.Fatalf("valid key rejected: %v", err)
	}
	got, err := dev.PublicKey(context.Background())
	if err != nil || got != key(7) {
		t.Fatalf("PublicKey() = %q, %v", got, err)
	}
}

func TestPeersLifecycle(t *testing.T) {
	ctx := context.Background()
	dev, err := NewDevice(key(1))
	if err != nil {
		t.Fatal(err)
	}

	if err := dev.SetPeer(ctx, peerSpec(key(2), "10.80.0.2")); err != nil {
		t.Fatalf("SetPeer: %v", err)
	}
	peers, err := dev.Peers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(peers) != 1 || peers[0].AllowedIPs != "10.80.0.2/32" {
		t.Fatalf("unexpected peers after set: %+v", peers)
	}

	// Re-applying the same public key must update, not duplicate.
	if err := dev.SetPeer(ctx, peerSpec(key(2), "10.80.0.3")); err != nil {
		t.Fatalf("SetPeer update: %v", err)
	}
	peers, _ = dev.Peers(ctx)
	if len(peers) != 1 || peers[0].AllowedIPs != "10.80.0.3/32" {
		t.Fatalf("expected one updated peer, got %+v", peers)
	}

	if err := dev.RemovePeer(ctx, key(2)); err != nil {
		t.Fatalf("RemovePeer: %v", err)
	}
	peers, _ = dev.Peers(ctx)
	if len(peers) != 0 {
		t.Fatalf("expected no peers after removal, got %+v", peers)
	}
	// Removing an unknown peer is not an error, matching `wg set peer remove`.
	if err := dev.RemovePeer(ctx, key(9)); err != nil {
		t.Fatalf("RemovePeer unknown: %v", err)
	}
}

func TestCheckerReportsCapacity(t *testing.T) {
	ctx := context.Background()
	dev, err := NewDevice(key(3))
	if err != nil {
		t.Fatal(err)
	}
	chk := NewChecker(dev, 4)
	if got := chk.CPUPercent(); got != 0 {
		t.Fatalf("idle load = %d, want 0", got)
	}
	for i := byte(10); i < 12; i++ {
		if err := dev.SetPeer(ctx, peerSpec(key(i), "10.80.0.4")); err != nil {
			t.Fatal(err)
		}
	}
	if got := chk.CPUPercent(); got != 50 {
		t.Fatalf("load with 2 of 4 peers = %d, want 50", got)
	}
	if !chk.InterfaceUp(ctx, "wg0") || !chk.IPForwarding() || !chk.FirewallLoaded(ctx, "inet aegis") || !chk.ServiceActive(ctx, "unbound") {
		t.Fatal("dev checker must report every host check as satisfied")
	}
}

func TestCheckerWithoutCapacity(t *testing.T) {
	dev, err := NewDevice(key(4))
	if err != nil {
		t.Fatal(err)
	}
	if got := NewChecker(dev, 0).CPUPercent(); got != 0 {
		t.Fatalf("load without capacity = %d, want 0", got)
	}
}
