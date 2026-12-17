// Package edgerelay runs the HTTPS relay next to a gateway instead of on the
// control plane. A client on a network that drops WireGuard data then reaches
// its gateway in one hop. The control plane still decides who may relay: every
// connection is checked against the device's live session through the API,
// with the client's own credentials, before a single packet moves.
package edgerelay

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/aegisvpn/backend/internal/relay"
)

var deviceID = regexp.MustCompile(`^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

// Config says where the API is, which gateway endpoint this relay belongs to,
// and where its WireGuard listens on this host.
type Config struct {
	// APIURL is the control plane base, such as https://host/api/v1.
	APIURL string
	// Endpoint is the gateway's public "ip:port", as the API puts it in the
	// tunnel config. Only sessions on this gateway are relayed.
	Endpoint string
	// Forward is where the packets go on this host, such as 127.0.0.1:51820.
	Forward string
	Client  *http.Client
}

type Server struct {
	cfg  Config
	hub  *relay.Hub
	mux  *http.ServeMux
	open func(w http.ResponseWriter, deviceID, gateway string) error
}

func New(cfg Config) *Server {
	if cfg.Client == nil {
		cfg.Client = &http.Client{Timeout: 10 * time.Second}
	}
	cfg.APIURL = strings.TrimRight(cfg.APIURL, "/")
	s := &Server{cfg: cfg, hub: relay.NewHub(), mux: http.NewServeMux()}
	s.open = s.hub.Serve
	s.mux.HandleFunc("GET /relay/{device_id}", s.handleRelay)
	s.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	return s
}

func (s *Server) Handler() http.Handler { return s.mux }

func writeError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"code": code, "message": message}})
}

func (s *Server) handleRelay(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("device_id")
	if !deviceID.MatchString(id) {
		writeError(w, http.StatusNotFound, "not_found", "unknown device")
		return
	}
	if !relay.Wanted(r) {
		w.Header().Set("Upgrade", relay.Protocol)
		writeError(w, http.StatusUpgradeRequired, "upgrade_required", "this endpoint only speaks "+relay.Protocol)
		return
	}
	status, err := s.authorize(r.Context(), id, r.Header.Get("Authorization"), r.Header.Get("X-Device-Token"))
	if err != nil {
		slog.Info("relay refused", "device", id, "status", status, "reason", err.Error())
		writeError(w, status, "relay_refused", "this device has no session on this gateway")
		return
	}
	slog.Info("relay open", "device", id, "forward", s.cfg.Forward)
	if err := s.open(w, id, s.cfg.Forward); err != nil {
		slog.Warn("relay failed", "device", id, "err", err)
		writeError(w, http.StatusBadGateway, "relay_failed", "the gateway is not reachable")
		return
	}
	slog.Info("relay closed", "device", id)
}

// authorize asks the API for the device's live tunnel with the caller's own
// credentials: the API answers only for the owner, and only while the session
// is up. The session must also be on this relay's gateway.
func (s *Server) authorize(ctx context.Context, id, auth, deviceToken string) (int, error) {
	if !strings.HasPrefix(auth, "Bearer ") || deviceToken == "" {
		return http.StatusUnauthorized, errors.New("missing credentials")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.cfg.APIURL+"/vpn/config/"+id, nil)
	if err != nil {
		return http.StatusInternalServerError, err
	}
	req.Header.Set("Authorization", auth)
	req.Header.Set("X-Device-Token", deviceToken)
	req.Header.Set("Accept", "application/json")
	res, err := s.cfg.Client.Do(req)
	if err != nil {
		return http.StatusBadGateway, fmt.Errorf("api unreachable: %w", err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 64<<10))
	if err != nil {
		return http.StatusBadGateway, err
	}
	switch {
	case res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden || res.StatusCode == http.StatusNotFound:
		return res.StatusCode, fmt.Errorf("api answered %d", res.StatusCode)
	case res.StatusCode != http.StatusOK:
		return http.StatusBadGateway, fmt.Errorf("api answered %d", res.StatusCode)
	}
	var envelope struct {
		Config struct {
			Endpoint string `json:"endpoint"`
		} `json:"config"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return http.StatusBadGateway, errors.New("api answer unreadable")
	}
	if envelope.Config.Endpoint != s.cfg.Endpoint {
		return http.StatusForbidden, fmt.Errorf("session is on %q, not %q", envelope.Config.Endpoint, s.cfg.Endpoint)
	}
	return http.StatusOK, nil
}
