// Package devplane gives the helper a development mode for machines that are
// not allowed to run WireGuard tunnel services or change firewall policy.
//
// It never touches the host: no tunnel service, no adapter, no Windows
// Firewall rule. The tunnel config is still validated by the same code the
// production helper uses, and the reported status follows the shape of
// `wg show <name> dump`, so the desktop client cannot tell the difference.
package devplane

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aegisvpn/helper/internal/firewall"
	"github.com/aegisvpn/helper/internal/wireguard"
)

// handshakeRefresh mirrors WireGuard's rekey interval closely enough that the
// client's staleness check (200 s) never trips on a healthy dev tunnel.
const handshakeRefresh = 15 * time.Second

type tunnel struct {
	peer      wireguard.Peer
	startedAt time.Time
	rxRate    int64
	txRate    int64
}

// Manager implements the tunnel half of the helper RPC in memory.
type Manager struct {
	mu      sync.Mutex
	now     func() time.Time
	tunnels map[string]*tunnel
}

func NewManager() *Manager {
	return &Manager{now: time.Now, tunnels: make(map[string]*tunnel)}
}

// Install validates the tunnel exactly like production and keeps it in memory.
func (m *Manager) Install(_ context.Context, name, cfg string) error {
	if err := wireguard.ValidateName(name); err != nil {
		return err
	}
	if err := wireguard.ValidateConfig(cfg); err != nil {
		return err
	}
	peer, err := parsePeer(cfg)
	if err != nil {
		return err
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(peer.PublicKey))
	seed := h.Sum32()

	m.mu.Lock()
	defer m.mu.Unlock()
	m.tunnels[name] = &tunnel{
		peer:      peer,
		startedAt: m.now(),
		rxRate:    24_000 + int64(seed%48_000),
		txRate:    4_000 + int64(seed%12_000),
	}
	return nil
}

func (m *Manager) Remove(_ context.Context, name string) error {
	if err := wireguard.ValidateName(name); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.tunnels, name)
	return nil
}

func (m *Manager) Status(_ context.Context, name string) (wireguard.Status, error) {
	if err := wireguard.ValidateName(name); err != nil {
		return wireguard.Status{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.tunnels[name]
	if !ok {
		return wireguard.Status{Present: false, Name: name}, nil
	}
	now := m.now()
	elapsed := now.Sub(t.startedAt)
	peer := t.peer
	// The first handshake needs a moment, as it does on a real interface.
	if elapsed >= time.Second {
		peer.LatestHandshake = now.Truncate(handshakeRefresh).Unix()
		secs := int64(elapsed / time.Second)
		peer.RxBytes = secs * t.rxRate
		peer.TxBytes = secs * t.txRate
	}
	return wireguard.Status{
		Present:    true,
		Name:       name,
		ListenPort: listenPort,
		Peers:      []wireguard.Peer{peer},
	}, nil
}

// listenPort is reported for shape only: the dev tunnel binds nothing.
const listenPort = 0

func parsePeer(cfg string) (wireguard.Peer, error) {
	var peer wireguard.Peer
	section := ""
	for _, raw := range strings.Split(cfg, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			section = strings.ToLower(strings.Trim(line, "[]"))
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if section != "peer" {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "publickey":
			peer.PublicKey = strings.TrimSpace(value)
		case "endpoint":
			peer.Endpoint = strings.TrimSpace(value)
		}
	}
	if peer.PublicKey == "" || peer.Endpoint == "" {
		return wireguard.Peer{}, errors.New("tunnel config has no peer public key or endpoint")
	}
	return peer, nil
}

// Keeper implements the kill switch half of the helper RPC. It records the
// armed state in memory and changes no firewall policy.
type Keeper struct {
	mu       sync.Mutex
	armed    bool
	endpoint string
}

func NewKeeper() *Keeper { return &Keeper{} }

func (k *Keeper) Armed() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.armed
}

// Arm validates its parameters like the real keeper, then records the state.
func (k *Keeper) Arm(_ context.Context, p firewall.ArmParams) error {
	if ip := net.ParseIP(p.EndpointIP); ip == nil || ip.To4() == nil {
		return fmt.Errorf("invalid endpoint ip %q", p.EndpointIP)
	}
	if p.EndpointPort < 1 || p.EndpointPort > 65535 {
		return fmt.Errorf("invalid endpoint port %d", p.EndpointPort)
	}
	if err := wireguard.ValidateName(p.TunnelName); err != nil {
		return err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	k.armed = true
	k.endpoint = net.JoinHostPort(p.EndpointIP, strconv.Itoa(p.EndpointPort))
	return nil
}

func (k *Keeper) Disarm(_ context.Context) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.armed = false
	k.endpoint = ""
	return nil
}
