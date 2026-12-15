package agent

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aegisvpn/gateway-agent/internal/config"
	"github.com/aegisvpn/gateway-agent/internal/wg"
)

const (
	maxBody     = 64 << 10
	maxSkew     = 60 * time.Second
	replayTTL   = 2 * time.Minute
	maxDumpPeers = 512
)

type Checker interface {
	InterfaceUp(ctx context.Context, iface string) bool
	IPForwarding() bool
	FirewallLoaded(ctx context.Context, table string) bool
	ServiceActive(ctx context.Context, name string) bool
	CPUPercent() int
}

type Server struct {
	cfg        config.Config
	dev        wg.Device
	chk        Checker
	hmacSecret []byte
	now        func() time.Time

	peerMu sync.Mutex
	seenMu sync.Mutex
	seen   map[string]time.Time

	mux *http.ServeMux
}

func New(cfg config.Config, dev wg.Device, chk Checker) *Server {
	s := &Server{
		cfg:        cfg,
		dev:        dev,
		chk:        chk,
		hmacSecret: []byte(cfg.HMACSecret),
		now:        time.Now,
		seen:       make(map[string]time.Time),
		mux:        http.NewServeMux(),
	}
	s.mux.HandleFunc("GET /v1/health", s.auth(s.handleHealth))
	s.mux.HandleFunc("PUT /v1/peers", s.auth(s.handlePutPeer))
	s.mux.HandleFunc("DELETE /v1/peers", s.auth(s.handleDeletePeer))
	return s
}

func (s *Server) Handler() http.Handler { return s.mux }

type healthResponse struct {
	Interface   string          `json:"interface"`
	PublicKey   string          `json:"public_key"`
	Up          bool            `json:"up"`
	PeersActive int             `json:"peers_active"`
	LoadPercent int             `json:"load_percent"`
	Subnet      string          `json:"subnet"`
	EgressIP    string          `json:"egress_ip,omitempty"`
	Checks      map[string]bool `json:"checks"`
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	publicKey, keyErr := s.dev.PublicKey(ctx)
	peers, peerErr := s.dev.Peers(ctx)
	up := keyErr == nil && peerErr == nil && s.chk.InterfaceUp(ctx, s.cfg.Iface)

	checks := map[string]bool{
		"interface":   keyErr == nil,
		"peers":       peerErr == nil,
		"ip_forward":  s.chk.IPForwarding(),
		"firewall":    s.chk.FirewallLoaded(ctx, s.cfg.NFTRule),
		"dns_service": s.chk.ServiceActive(ctx, s.cfg.DNSService),
	}
	resp := healthResponse{
		Interface:   s.cfg.Iface,
		PublicKey:   publicKey,
		Up:          up,
		PeersActive: len(peers),
		LoadPercent: s.chk.CPUPercent(),
		Subnet:      s.cfg.Subnet.String(),
		EgressIP:    s.cfg.EgressIP,
		Checks:      checks,
	}
	writeJSON(w, http.StatusOK, resp)
}

type peerRequest struct {
	PublicKey    string `json:"public_key"`
	AllowedIP    string `json:"allowed_ip"`
	PresharedKey string `json:"preshared_key"`
	Description  string `json:"description"`
}

func (s *Server) validatePeer(req peerRequest) (*wg.PeerSpec, string) {
	if !validKey(req.PublicKey) {
		return nil, "public_key must be a 32-byte base64 key"
	}
	if !validKey(req.PresharedKey) {
		return nil, "preshared_key must be a 32-byte base64 key"
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(req.AllowedIP))
	if err != nil || !addr.Is4() {
		return nil, "allowed_ip must be an IPv4 address"
	}
	if !s.cfg.Subnet.Contains(addr) || addr == s.cfg.GatewayIP || addr == s.cfg.Subnet.Masked().Addr() || addr == broadcast(s.cfg.Subnet) {
		return nil, "allowed_ip must be a usable host address inside the VPN subnet"
	}
	if len(req.Description) > 80 {
		return nil, "description must be at most 80 characters"
	}
	return &wg.PeerSpec{
		PublicKey:    req.PublicKey,
		AllowedIP:    addr.String(),
		PresharedKey: req.PresharedKey,
		Description:  req.Description,
	}, ""
}

func (s *Server) handlePutPeer(w http.ResponseWriter, r *http.Request) {
	var req peerRequest
	if err := decodeStrict(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "request body is not valid for this endpoint")
		return
	}
	spec, problem := s.validatePeer(req)
	if spec == nil {
		writeError(w, http.StatusBadRequest, "validation_error", problem)
		return
	}

	s.peerMu.Lock()
	defer s.peerMu.Unlock()

	peers, err := s.dev.Peers(r.Context())
	if err != nil {
		slog.Error("read peers failed", "err", err)
		writeError(w, http.StatusInternalServerError, "wireguard_error", "could not read the wireguard interface")
		return
	}
	existing := false
	for _, p := range peers {
		if p.PublicKey == spec.PublicKey {
			existing = true
			break
		}
		if p.AllowedIPs == spec.AllowedIP+"/32" || p.AllowedIPs == spec.AllowedIP {
			writeError(w, http.StatusConflict, "ip_in_use", "another peer already holds this address")
			return
		}
	}
	if !existing && len(peers) >= s.cfg.MaxPeers {
		writeError(w, http.StatusConflict, "gateway_full", "gateway reached its peer capacity")
		return
	}
	if err := s.dev.SetPeer(r.Context(), *spec); err != nil {
		slog.Error("set peer failed", "err", err)
		writeError(w, http.StatusInternalServerError, "wireguard_error", "could not apply the peer to the interface")
		return
	}
	slog.Info("peer applied", "allowed_ip", spec.AllowedIP, "updated", existing)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "updated": existing})
}

func (s *Server) handleDeletePeer(w http.ResponseWriter, r *http.Request) {
	key := strings.TrimSpace(r.URL.Query().Get("public_key"))
	if !validKey(key) {
		writeError(w, http.StatusBadRequest, "validation_error", "public_key query parameter must be a 32-byte base64 key")
		return
	}
	s.peerMu.Lock()
	defer s.peerMu.Unlock()
	if err := s.dev.RemovePeer(r.Context(), key); err != nil {
		slog.Error("remove peer failed", "err", err)
		writeError(w, http.StatusInternalServerError, "wireguard_error", "could not remove the peer from the interface")
		return
	}
	slog.Info("peer removed", "key_prefix", key[:6])
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// auth enforces the HMAC signature and rejects replayed signatures.
func (s *Server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tsRaw := r.Header.Get("X-Aegis-Timestamp")
		sig := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Aegis-Signature")))
		ts, err := strconv.ParseInt(tsRaw, 10, 64)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "unauthorized", "missing or invalid timestamp")
			return
		}
		if skew := s.now().Sub(time.Unix(ts, 0)); skew > maxSkew || skew < -maxSkew {
			writeError(w, http.StatusUnauthorized, "unauthorized", "timestamp outside the allowed window")
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
		if err != nil || len(body) > maxBody {
			writeError(w, http.StatusRequestEntityTooLarge, "invalid_request", "request body is too large")
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))

		mac := hmac.New(sha256.New, s.hmacSecret)
		mac.Write([]byte(tsRaw))
		mac.Write([]byte("\n"))
		mac.Write([]byte(r.Method))
		mac.Write([]byte("\n"))
		mac.Write([]byte(r.URL.Path))
		mac.Write([]byte("\n"))
		mac.Write(body)
		want := hex.EncodeToString(mac.Sum(nil))
		if !hmac.Equal([]byte(sig), []byte(want)) {
			writeError(w, http.StatusUnauthorized, "unauthorized", "signature is not valid")
			return
		}
		if !s.markSeen(sig) {
			writeError(w, http.StatusUnauthorized, "unauthorized", "replayed request")
			return
		}
		next(w, r)
	}
}

func (s *Server) markSeen(sig string) bool {
	s.seenMu.Lock()
	defer s.seenMu.Unlock()
	now := s.now()
	for k, at := range s.seen {
		if now.Sub(at) > replayTTL {
			delete(s.seen, k)
		}
	}
	if _, dup := s.seen[sig]; dup {
		return false
	}
	s.seen[sig] = now
	return true
}

func validKey(k string) bool {
	raw, err := base64.StdEncoding.DecodeString(k)
	if err != nil || len(raw) != 32 {
		return false
	}
	return base64.StdEncoding.EncodeToString(raw) == k
}

func broadcast(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().As4()
	base := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	last := base | ^uint32(0)>>uint(p.Bits())
	return netip.AddrFrom4([4]byte{byte(last >> 24), byte(last >> 16), byte(last >> 8), byte(last)})
}

func decodeStrict(r *http.Request, dst any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("body must contain a single JSON object")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(payload); err != nil {
		slog.Error("write response", "err", err)
	}
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{"error": map[string]string{"code": code, "message": message}})
}
