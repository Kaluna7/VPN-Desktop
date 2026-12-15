package app

import (
	"context"
	"errors"
	"time"

	"github.com/aegisvpn/backend/internal/model"
	"github.com/aegisvpn/backend/internal/store"
)

type CapacityView struct {
	MaxPeers    int `json:"max_peers"`
	ActivePeers int `json:"active_peers"`
}

type ServerView struct {
	ID           string       `json:"id"`
	Slug         string       `json:"slug"`
	Name         string       `json:"name"`
	CountryCode  string       `json:"country_code"`
	City         string       `json:"city"`
	Endpoint     string       `json:"endpoint"`
	Port         int          `json:"port"`
	Status       string       `json:"status"`
	LoadPercent  int          `json:"load_percent"`
	LatencyMS    *int         `json:"latency_ms"`
	Capacity     CapacityView `json:"capacity"`
	LastHealthAt *time.Time   `json:"last_health_at"`
}

type HealthView struct {
	ID           string          `json:"id"`
	Status       string          `json:"status"`
	LoadPercent  int             `json:"load_percent"`
	LatencyMS    *int            `json:"latency_ms"`
	ActivePeers  int             `json:"active_peers"`
	MaxPeers     int             `json:"max_peers"`
	LastHealthAt *time.Time      `json:"last_health_at"`
	EgressIP     string          `json:"egress_ip,omitempty"`
	Checks       map[string]bool `json:"checks,omitempty"`
}

// ToView exposes only the fields a regular client needs. Gateway keys, subnets
// and agent URLs stay server side.
func ToView(srv model.Server) ServerView {
	return ServerView{
		ID:           srv.ID,
		Slug:         srv.Slug,
		Name:         srv.Name,
		CountryCode:  srv.CountryCode,
		City:         srv.City,
		Endpoint:     srv.Endpoint,
		Port:         srv.Port,
		Status:       srv.Status,
		LoadPercent:  srv.LoadPercent,
		LatencyMS:    srv.LatencyMS,
		Capacity:     CapacityView{MaxPeers: srv.MaxPeers, ActivePeers: srv.ActivePeers},
		LastHealthAt: srv.LastHealthAt,
	}
}

func ToViews(servers []model.Server) []ServerView {
	out := make([]ServerView, 0, len(servers))
	for _, srv := range servers {
		out = append(out, ToView(srv))
	}
	return out
}

func (s *Service) ListServers(ctx context.Context, includeDisabled bool) ([]model.Server, error) {
	return s.store.ListServers(ctx, includeDisabled)
}

func (s *Service) ServerHealth(ctx context.Context, id string) (HealthView, error) {
	srv, err := s.store.ServerByID(ctx, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return HealthView{}, notFound("server not found")
		}
		return HealthView{}, err
	}
	return healthView(srv), nil
}

func healthView(srv model.Server) HealthView {
	return HealthView{
		ID:           srv.ID,
		Status:       srv.Status,
		LoadPercent:  srv.LoadPercent,
		LatencyMS:    srv.LatencyMS,
		ActivePeers:  srv.ActivePeers,
		MaxPeers:     srv.MaxPeers,
		LastHealthAt: srv.LastHealthAt,
		EgressIP:     deref(srv.EgressIP),
	}
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
