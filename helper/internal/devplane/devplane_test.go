package devplane

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/aegisvpn/helper/internal/firewall"
)

func key(b byte) string {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = b
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func testConfig() string {
	return strings.Join([]string{
		"[Interface]",
		"PrivateKey = " + key(1),
		"Address = 10.80.0.2/32",
		"DNS = 10.80.0.1",
		"MTU = 1420",
		"[Peer]",
		"PublicKey = " + key(2),
		"PresharedKey = " + key(3),
		"Endpoint = 127.0.0.1:51820",
		"AllowedIPs = 0.0.0.0/0",
		"PersistentKeepalive = 25",
	}, "\n")
}

func TestInstallRequiresValidInput(t *testing.T) {
	ctx := context.Background()
	m := NewManager()
	if err := m.Install(ctx, "Bad Name", testConfig()); err == nil {
		t.Fatal("expected an invalid tunnel name to be rejected")
	}
	if err := m.Install(ctx, "aegis", "[Interface]\nPrivateKey = nope\n"); err == nil {
		t.Fatal("expected an invalid tunnel config to be rejected")
	}
	st, err := m.Status(ctx, "aegis")
	if err != nil {
		t.Fatal(err)
	}
	if st.Present {
		t.Fatal("a rejected config must not leave a tunnel behind")
	}
}

func TestTunnelLifecycle(t *testing.T) {
	ctx := context.Background()
	m := NewManager()
	clock := time.Unix(1_700_000_000, 0)
	m.now = func() time.Time { return clock }

	if err := m.Install(ctx, "aegis", testConfig()); err != nil {
		t.Fatalf("Install: %v", err)
	}
	st, err := m.Status(ctx, "aegis")
	if err != nil {
		t.Fatal(err)
	}
	if !st.Present || len(st.Peers) != 1 {
		t.Fatalf("unexpected status: %+v", st)
	}
	if st.Peers[0].PublicKey != key(2) || st.Peers[0].Endpoint != "127.0.0.1:51820" {
		t.Fatalf("peer not taken from the config: %+v", st.Peers[0])
	}
	if st.Peers[0].LatestHandshake != 0 || st.Peers[0].RxBytes != 0 {
		t.Fatalf("handshake must not exist before the first second: %+v", st.Peers[0])
	}

	clock = clock.Add(5 * time.Second)
	st, err = m.Status(ctx, "aegis")
	if err != nil {
		t.Fatal(err)
	}
	peer := st.Peers[0]
	if peer.LatestHandshake == 0 {
		t.Fatal("expected a handshake after the first second")
	}
	if peer.RxBytes <= 0 || peer.TxBytes <= 0 {
		t.Fatalf("expected traffic counters to grow: rx=%d tx=%d", peer.RxBytes, peer.TxBytes)
	}
	firstRx := peer.RxBytes

	clock = clock.Add(2 * time.Second)
	st, _ = m.Status(ctx, "aegis")
	if st.Peers[0].RxBytes <= firstRx {
		t.Fatal("expected counters to keep growing")
	}
	if clock.Sub(time.Unix(st.Peers[0].LatestHandshake, 0)) > 200*time.Second {
		t.Fatal("handshake must stay fresh enough for the client staleness check")
	}

	if err := m.Remove(ctx, "aegis"); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	st, err = m.Status(ctx, "aegis")
	if err != nil {
		t.Fatal(err)
	}
	if st.Present {
		t.Fatal("tunnel still present after Remove")
	}
}

func TestKeeperArmsAndValidates(t *testing.T) {
	ctx := context.Background()
	k := NewKeeper()
	if k.Armed() {
		t.Fatal("keeper must start disarmed")
	}
	bad := []firewall.ArmParams{
		{EndpointIP: "not-an-ip", EndpointPort: 51820, TunnelName: "aegis"},
		{EndpointIP: "127.0.0.1", EndpointPort: 0, TunnelName: "aegis"},
		{EndpointIP: "127.0.0.1", EndpointPort: 51820, TunnelName: "Bad Name"},
	}
	for _, p := range bad {
		if err := k.Arm(ctx, p); err == nil {
			t.Fatalf("expected %+v to be rejected", p)
		}
	}
	if k.Armed() {
		t.Fatal("a rejected arm request must not arm the keeper")
	}
	if err := k.Arm(ctx, firewall.ArmParams{EndpointIP: "127.0.0.1", EndpointPort: 51820, TunnelName: "aegis"}); err != nil {
		t.Fatalf("Arm: %v", err)
	}
	if !k.Armed() {
		t.Fatal("keeper not armed")
	}
	if err := k.Disarm(ctx); err != nil {
		t.Fatalf("Disarm: %v", err)
	}
	if k.Armed() {
		t.Fatal("keeper still armed after Disarm")
	}
}
