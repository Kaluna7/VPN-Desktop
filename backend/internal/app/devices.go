package app

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"github.com/aegisvpn/backend/internal/auth"
	"github.com/aegisvpn/backend/internal/gateway"
	"github.com/aegisvpn/backend/internal/model"
	"github.com/aegisvpn/backend/internal/store"
)

type PeerView struct {
	ServerID   string `json:"server_id"`
	ServerName string `json:"server_name"`
	AssignedIP string `json:"assigned_ip"`
	State      string `json:"state"`
}

type DeviceView struct {
	model.Device
	Peers []PeerView
}

type CreatedDevice struct {
	Device      model.Device
	DeviceToken string
	Created     bool
}

func (s *Service) upsertDevice(ctx context.Context, userID string, in DeviceInput, ip string) (model.Device, string, bool, error) {
	// A private key must never reach the control plane. Reject and record it.
	if in.PrivateKey != nil && strings.TrimSpace(*in.PrivateKey) != "" {
		s.auditFail(ctx, userID, ip, "device.create", "device", "", map[string]any{"reason": "private_key_supplied"})
		return model.Device{}, "", false, invalid("private_key", "private keys never leave the device; send only the public key")
	}
	name := strings.TrimSpace(in.Name)
	if name == "" || len([]rune(name)) > 80 {
		return model.Device{}, "", false, invalid("name", "device name must be 1 to 80 characters")
	}
	platform := trimLower(in.Platform)
	if !model.ValidPlatform(platform) {
		return model.Device{}, "", false, invalid("platform", "platform must be windows, linux, macos, android or ios")
	}
	if !model.ValidWireGuardKey(in.PublicKey) {
		return model.Device{}, "", false, invalid("public_key", "public_key must be a 32-byte X25519 key in standard base64")
	}
	token, hash, err := auth.NewOpaqueToken()
	if err != nil {
		return model.Device{}, "", false, err
	}
	device, created, err := s.store.UpsertDevice(ctx, userID, name, platform, in.PublicKey, hash)
	if err != nil {
		if errors.Is(err, store.ErrPublicKeyInUse) {
			return model.Device{}, "", false, conflict("device_key_in_use", "this device key is registered to another account")
		}
		if errors.Is(err, store.ErrConflict) {
			return model.Device{}, "", false, conflict("device_exists", "this public key is already registered")
		}
		return model.Device{}, "", false, err
	}
	return device, token, created, nil
}

func (s *Service) CreateDevice(ctx context.Context, userID string, in DeviceInput, ip string) (CreatedDevice, error) {
	device, token, created, err := s.upsertDevice(ctx, userID, in, ip)
	if err != nil {
		return CreatedDevice{}, err
	}
	s.auditOK(ctx, userID, ip, "device.create", "device", device.ID, map[string]any{"created": created, "platform": device.Platform})
	return CreatedDevice{Device: device, DeviceToken: token, Created: created}, nil
}

func (s *Service) ListDevices(ctx context.Context, userID string) ([]DeviceView, error) {
	devices, err := s.store.ListDevices(ctx, userID)
	if err != nil {
		return nil, err
	}
	servers, err := s.store.ListServers(ctx, true)
	if err != nil {
		return nil, err
	}
	names := make(map[string]string, len(servers))
	for _, srv := range servers {
		names[srv.ID] = srv.Name
	}
	out := make([]DeviceView, 0, len(devices))
	for _, d := range devices {
		peers, err := s.store.PeersByDevice(ctx, d.ID)
		if err != nil {
			return nil, err
		}
		views := make([]PeerView, 0, len(peers))
		for _, p := range peers {
			views = append(views, PeerView{
				ServerID:   p.ServerID,
				ServerName: names[p.ServerID],
				AssignedIP: p.AssignedIP,
				State:      p.State,
			})
		}
		out = append(out, DeviceView{Device: d, Peers: views})
	}
	return out, nil
}

// RevokeDevice removes the device's peers from every gateway, then revokes the
// device locally. Ownership is checked before anything touches a gateway.
func (s *Service) RevokeDevice(ctx context.Context, userID, deviceID, ip string) error {
	device, err := s.store.DeviceByID(ctx, deviceID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return notFound("device not found")
		}
		return err
	}
	if device.UserID != userID {
		return notFound("device not found")
	}
	peers, err := s.store.RevokePeersForDevice(ctx, deviceID)
	if err != nil {
		return err
	}
	for _, p := range peers {
		srv, err := s.store.ServerByID(ctx, p.ServerID)
		if err != nil {
			continue
		}
		if err := s.gw.DeletePeer(ctx, srv, p.PublicKey); err != nil {
			slog.Warn("gateway peer removal failed during device revoke", "server", srv.Slug, "err", err)
			s.auditFail(ctx, userID, ip, "gateway.peer.delete", "peer", p.ID, map[string]any{"server": srv.Slug, "during": "device_revoke"})
		}
	}
	if _, err := s.store.RevokeDevice(ctx, userID, deviceID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return notFound("device not found")
		}
		return err
	}
	s.auditOK(ctx, userID, ip, "device.revoke", "device", deviceID, map[string]any{"peers_removed": len(peers)})
	return nil
}

// authorizeDevice enforces object-level access for VPN endpoints: the device
// must exist, belong to the caller, not be revoked, and present its token.
func (s *Service) authorizeDevice(ctx context.Context, userID, deviceID, deviceToken string) (model.Device, error) {
	device, err := s.store.DeviceByID(ctx, deviceID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return model.Device{}, notFound("device not found")
		}
		return model.Device{}, err
	}
	if device.UserID != userID {
		// Same answer as unknown ID so device IDs cannot be enumerated.
		return model.Device{}, notFound("device not found")
	}
	if device.RevokedAt != nil {
		return model.Device{}, fail(http.StatusUnauthorized, "device_revoked", "this device was revoked; register it again", "")
	}
	if device.DeviceTokenHash == nil || strings.TrimSpace(deviceToken) == "" {
		return model.Device{}, fail(http.StatusUnauthorized, "device_auth_required", "X-Device-Token header is required", "")
	}
	got := auth.HashToken(deviceToken)
	if subtle.ConstantTimeCompare([]byte(got), []byte(*device.DeviceTokenHash)) != 1 {
		return model.Device{}, fail(http.StatusUnauthorized, "device_auth_invalid", "device token is not valid", "")
	}
	return device, nil
}

// mapGatewayError converts transport failures into API errors without leaking
// gateway internals to the client.
func mapGatewayError(err error, serverSlug string) *Error {
	switch {
	case errors.Is(err, gateway.ErrCertMismatch):
		return fail(http.StatusBadGateway, "gateway_error", fmt.Sprintf("gateway %s presented an unexpected certificate", serverSlug), "")
	case errors.Is(err, gateway.ErrRejected):
		return fail(http.StatusBadGateway, "gateway_error", fmt.Sprintf("gateway %s rejected the request", serverSlug), "")
	default:
		return gatewayUnavailable(fmt.Sprintf("gateway %s is not reachable right now", serverSlug))
	}
}
