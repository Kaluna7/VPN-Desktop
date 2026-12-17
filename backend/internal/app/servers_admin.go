package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"

	"github.com/aegisvpn/backend/internal/model"
	"github.com/aegisvpn/backend/internal/store"
)

func (s *Service) RegisterServer(ctx context.Context, adminID string, in ServerInput, ip string) (model.Server, error) {
	if err := in.normalizeAndValidate(); err != nil {
		return model.Server{}, err
	}
	var egress *string
	if in.EgressIP != "" {
		v := in.EgressIP
		egress = &v
	}
	created, err := s.store.CreateServer(ctx, model.Server{
		Slug:        in.Slug,
		Name:        in.Name,
		CountryCode: in.CountryCode,
		City:        in.City,
		Hostname:    in.Hostname,
		Endpoint:    in.Endpoint,
		Port:        in.Port,
		Subnet:      in.Subnet,
		GatewayIP:   in.GatewayIP,
		DNSServers:  in.DNSServers,
		PublicKey:   in.PublicKey,
		MTU:         in.MTU,
		EgressIP:    egress,
		AgentURL:    in.AgentURL,
		AgentCertFP: in.AgentCertFP,
		RelayURL:    in.RelayURL,
		MaxPeers:    in.MaxPeers,
		Status:      model.ServerOffline,
		StatusField: "active",
	})
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			return model.Server{}, conflict("server_exists", "a gateway with this slug, subnet or host already exists")
		}
		return model.Server{}, err
	}
	s.auditOK(ctx, adminID, ip, "admin.server.register", "server", created.ID, map[string]any{"slug": created.Slug, "subnet": created.Subnet})
	return created, nil
}

func (s *Service) SetServerStatus(ctx context.Context, adminID, serverID, status, statusField, ip string) error {
	switch status {
	case model.ServerOnline, model.ServerDegraded, model.ServerOffline, model.ServerMaintenance:
	default:
		return invalid("status", "status must be online, degraded, offline or maintenance")
	}
	switch statusField {
	case "", "active", "disabled":
	default:
		return invalid("status_field", "status_field must be active or disabled")
	}
	srv, err := s.store.ServerByID(ctx, serverID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return notFound("server not found")
		}
		return err
	}
	if statusField == "" {
		statusField = srv.StatusField
	}
	if err := s.store.UpdateServerStatus(ctx, serverID, status, statusField); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return notFound("server not found")
		}
		return err
	}
	s.auditOK(ctx, adminID, ip, "admin.server.status", "server", serverID, map[string]any{"status": status, "status_field": statusField})
	return nil
}

// SyncServerHealth asks the gateway agent for its health and stores the result.
// An unreachable agent is not an error for the caller: the server is marked
// offline and that is exactly what the caller wants to see.
func (s *Service) SyncServerHealth(ctx context.Context, serverID string) (HealthView, error) {
	srv, err := s.store.ServerByID(ctx, serverID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return HealthView{}, notFound("server not found")
		}
		return HealthView{}, err
	}
	now := s.now()
	if srv.StatusField == "disabled" {
		return healthView(srv), nil
	}

	start := s.now()
	h, err := s.gw.Health(ctx, srv)
	elapsed := int(s.now().Sub(start).Milliseconds())
	if err != nil {
		slog.Warn("gateway health check failed", "server", srv.Slug, "err", err)
		if uerr := s.store.UpdateServerHealth(ctx, serverID, model.ServerOffline, 0, nil, nil, now); uerr != nil {
			return HealthView{}, uerr
		}
		srv.Status = model.ServerOffline
		srv.LoadPercent = 0
		srv.LastHealthAt = &now
		return healthView(srv), nil
	}

	status := model.ServerOnline
	if !h.Up || h.Subnet != srv.Subnet || h.PublicKey != srv.PublicKey {
		status = model.ServerDegraded
	}
	for _, ok := range h.Checks {
		if !ok {
			status = model.ServerDegraded
		}
	}
	load := h.LoadPercent
	if load < 0 {
		load = 0
	}
	if load > 100 {
		load = 100
	}
	var egress *string
	if h.EgressIP != "" {
		if parsed, perr := netip.ParseAddr(h.EgressIP); perr == nil && parsed.Is4() {
			v := parsed.String()
			egress = &v
		}
	}
	if err := s.store.UpdateServerHealth(ctx, serverID, status, load, &elapsed, egress, now); err != nil {
		return HealthView{}, err
	}
	return HealthView{
		ID:           serverID,
		Status:       status,
		LoadPercent:  load,
		LatencyMS:    &elapsed,
		ActivePeers:  srv.ActivePeers,
		MaxPeers:     srv.MaxPeers,
		LastHealthAt: &now,
		EgressIP:     deref(egress),
		Checks:       h.Checks,
	}, nil
}

// PollAllHealth refreshes every enabled gateway; used by the background loop.
func (s *Service) PollAllHealth(ctx context.Context) {
	servers, err := s.store.ListServers(ctx, true)
	if err != nil {
		slog.Error("health poll: list servers", "err", err)
		return
	}
	for _, srv := range servers {
		if srv.StatusField == "disabled" {
			continue
		}
		if _, err := s.SyncServerHealth(ctx, srv.ID); err != nil {
			slog.Error("health poll failed", "server", srv.Slug, "err", err)
		}
	}
}

// CleanupStale removes peers whose device has not connected for staleAfter.
func (s *Service) CleanupStale(ctx context.Context) (int, error) {
	cutoff := s.now().Add(-s.staleAfter)
	peers, err := s.store.StalePeers(ctx, cutoff)
	if err != nil {
		return 0, err
	}
	removed := 0
	for _, p := range peers {
		srv, err := s.store.ServerByID(ctx, p.ServerID)
		if err != nil {
			continue
		}
		if err := s.gw.DeletePeer(ctx, srv, p.PublicKey); err != nil {
			slog.Warn("stale peer removal failed on gateway", "server", srv.Slug, "err", err)
			continue
		}
		if err := s.store.PrunePeer(ctx, p.ID); err != nil {
			return removed, fmt.Errorf("prune peer %s: %w", p.ID, err)
		}
		removed++
	}
	return removed, nil
}
