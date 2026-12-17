package app

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"strconv"
	"strings"

	"github.com/aegisvpn/backend/internal/model"
	"github.com/aegisvpn/backend/internal/store"
)

// ConvergenceURLs are probed by the client through the tunnel to confirm the
// egress IP. They are plain "what is my IP" endpoints and see no secrets.
var ConvergenceURLs = []string{"https://ifconfig.co/ip", "https://api.ipify.org"}

type ConfigEnvelope struct {
	Address             string   `json:"address"`
	DNS                 []string `json:"dns"`
	MTU                 int      `json:"mtu"`
	PeerPublicKey       string   `json:"peer_public_key"`
	PresharedKey        string   `json:"preshared_key"`
	Endpoint            string   `json:"endpoint"`
	AllowedIPs          []string `json:"allowed_ips"`
	PersistentKeepalive int      `json:"persistent_keepalive"`
}

type ServerRef struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	CountryCode string `json:"country_code"`
	City        string `json:"city"`
	Endpoint    string `json:"endpoint"`
	Port        int    `json:"port"`
	// RelayURL is the HTTPS relay next to the gateway; the client appends
	// /{device_id}. Empty means the control plane's own relay.
	RelayURL string `json:"relay_url,omitempty"`
}

type ConnectResult struct {
	SessionID       string         `json:"session_id"`
	Server          ServerRef      `json:"server"`
	Config          ConfigEnvelope `json:"config"`
	EgressIP        string         `json:"egress_ip"`
	ConvergenceURLs []string       `json:"convergence_urls"`
}

func endpointString(srv model.Server) string {
	return net.JoinHostPort(srv.Endpoint, strconv.Itoa(srv.Port))
}

func buildEnvelope(srv model.Server, peer model.Peer, sessionID string) ConnectResult {
	dns := srv.DNSServers
	if len(dns) == 0 {
		dns = []string{srv.GatewayIP}
	}
	return ConnectResult{
		SessionID: sessionID,
		Server: ServerRef{
			ID:          srv.ID,
			Name:        srv.Name,
			CountryCode: srv.CountryCode,
			City:        srv.City,
			Endpoint:    srv.Endpoint,
			Port:        srv.Port,
			RelayURL:    srv.RelayURL,
		},
		Config: ConfigEnvelope{
			Address:             peer.AssignedIP + "/32",
			DNS:                 dns,
			MTU:                 srv.MTU,
			PeerPublicKey:       srv.PublicKey,
			PresharedKey:        peer.PresharedKey,
			Endpoint:            endpointString(srv),
			AllowedIPs:          []string{"0.0.0.0/0", "::/0"},
			PersistentKeepalive: 25,
		},
		EgressIP:        deref(srv.EgressIP),
		ConvergenceURLs: ConvergenceURLs,
	}
}

// Connect provisions the device's peer on the chosen gateway and returns the
// configuration envelope. The client's private key is never involved.
func (s *Service) Connect(ctx context.Context, userID, deviceID, serverID, deviceToken, ip string) (ConnectResult, error) {
	device, err := s.authorizeDevice(ctx, userID, deviceID, deviceToken)
	if err != nil {
		return ConnectResult{}, err
	}

	srv, err := s.store.ServerByID(ctx, serverID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return ConnectResult{}, notFound("server not found")
		}
		return ConnectResult{}, err
	}
	if srv.StatusField != "active" {
		return ConnectResult{}, notFound("server not found")
	}
	if srv.Status != model.ServerOnline {
		return ConnectResult{}, gatewayUnavailable("server " + srv.Name + " is " + srv.Status + "; pick another location")
	}
	if srv.ActivePeers >= srv.MaxPeers {
		return ConnectResult{}, conflict("server_full", "server "+srv.Name+" is at capacity")
	}

	// A device holds one live tunnel: lock and remove peers on other gateways.
	others, err := s.store.LockOtherPeers(ctx, device.ID, srv.ID)
	if err != nil {
		return ConnectResult{}, err
	}
	for _, p := range others {
		otherSrv, err := s.store.ServerByID(ctx, p.ServerID)
		if err != nil {
			continue
		}
		if err := s.gw.DeletePeer(ctx, otherSrv, p.PublicKey); err != nil {
			slog.Warn("could not remove previous peer during switch", "server", otherSrv.Slug, "err", err)
			s.auditFail(ctx, userID, ip, "gateway.peer.delete", "peer", p.ID, map[string]any{"server": otherSrv.Slug, "during": "switch"})
		}
	}

	psk := ""
	if existing, err := s.store.PeerByDeviceAndServer(ctx, device.ID, srv.ID); err == nil {
		if existing.State != model.PeerRevoked {
			psk = existing.PresharedKey
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		return ConnectResult{}, err
	}
	if psk == "" {
		psk, err = newPresharedKey()
		if err != nil {
			return ConnectResult{}, err
		}
	}

	peer, err := s.store.AllocatePeer(ctx, srv.ID, device.ID, userID, device.PublicKey, psk)
	if err != nil {
		if strings.HasPrefix(err.Error(), "server full") {
			return ConnectResult{}, conflict("server_full", "server "+srv.Name+" is at capacity")
		}
		if errors.Is(err, store.ErrPublicKeyInUse) {
			return ConnectResult{}, conflict("device_key_in_use", "this device key is registered to another account; sign out and sign in again")
		}
		return ConnectResult{}, err
	}

	if err := s.gw.PutPeer(ctx, srv, gatewayPeerSpec(peer, device)); err != nil {
		s.auditFail(ctx, userID, ip, "vpn.connect", "server", srv.ID, map[string]any{"reason": "gateway_error"})
		return ConnectResult{}, mapGatewayError(err, srv.Slug)
	}

	sessionID := newUUID()
	if err := s.store.ActivatePeer(ctx, peer.ID, sessionID); err != nil {
		return ConnectResult{}, err
	}
	if err := s.store.TouchDevice(ctx, device.ID); err != nil {
		slog.Warn("touch device failed", "err", err)
	}
	s.auditOK(ctx, userID, ip, "vpn.connect", "server", srv.ID, map[string]any{
		"device_id": device.ID,
		"assigned":  peer.AssignedIP,
		"session":   sessionID,
		"switched":  len(others),
	})
	return buildEnvelope(srv, peer, sessionID), nil
}

// Disconnect disables the peer on its gateway but keeps the address reserved.
func (s *Service) Disconnect(ctx context.Context, userID, deviceID, sessionID, deviceToken, ip string) error {
	device, err := s.authorizeDevice(ctx, userID, deviceID, deviceToken)
	if err != nil {
		return err
	}
	peer, err := s.store.ActivePeerForDevice(ctx, userID, device.ID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil // already disconnected; idempotent
		}
		return err
	}
	if sessionID != "" && peer.SessionID != nil && *peer.SessionID != sessionID {
		return conflict("session_mismatch", "session_id does not match the active tunnel")
	}
	srv, err := s.store.ServerByID(ctx, peer.ServerID)
	if err != nil {
		return err
	}
	if err := s.store.LockPeer(ctx, peer.ID); err != nil {
		return err
	}
	if err := s.gw.DeletePeer(ctx, srv, peer.PublicKey); err != nil {
		s.auditFail(ctx, userID, ip, "vpn.disconnect", "server", srv.ID, map[string]any{"reason": "gateway_error"})
		return mapGatewayError(err, srv.Slug)
	}
	s.auditOK(ctx, userID, ip, "vpn.disconnect", "server", srv.ID, map[string]any{"device_id": device.ID})
	return nil
}

// RelayTarget returns the WireGuard address of the gateway the device has a live
// session on, so a relay can only ever reach that one endpoint.
func (s *Service) RelayTarget(ctx context.Context, userID, deviceID, deviceToken string) (string, error) {
	device, err := s.authorizeDevice(ctx, userID, deviceID, deviceToken)
	if err != nil {
		return "", err
	}
	peer, err := s.store.ActivePeerForDevice(ctx, userID, device.ID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return "", notFound("no active session")
		}
		return "", err
	}
	srv, err := s.store.ServerByID(ctx, peer.ServerID)
	if err != nil {
		return "", err
	}
	return endpointString(srv), nil
}

// ActiveConfig rebuilds the tunnel envelope for the device's live session.
func (s *Service) ActiveConfig(ctx context.Context, userID, deviceID, deviceToken string) (ConnectResult, error) {
	device, err := s.authorizeDevice(ctx, userID, deviceID, deviceToken)
	if err != nil {
		return ConnectResult{}, err
	}
	peer, err := s.store.ActivePeerForDevice(ctx, userID, device.ID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return ConnectResult{}, notFound("no active session")
		}
		return ConnectResult{}, err
	}
	srv, err := s.store.ServerByID(ctx, peer.ServerID)
	if err != nil {
		return ConnectResult{}, err
	}
	return buildEnvelope(srv, peer, deref(peer.SessionID)), nil
}
