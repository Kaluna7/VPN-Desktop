package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"github.com/aegisvpn/backend/internal/app"
	"github.com/aegisvpn/backend/internal/httpx"
	"github.com/aegisvpn/backend/internal/model"
	"github.com/aegisvpn/backend/internal/ratelimit"
	"github.com/aegisvpn/backend/internal/relay"
)

type Server struct {
	svc      *app.Service
	mux      *http.ServeMux
	limiters map[string]*ratelimit.Limiter
	relays   *relay.Hub
}

type limits struct {
	perMinute int
	burst     int
}

var routeLimits = map[string]limits{
	"register": {5, 5},
	"login":    {10, 10},
	"refresh":  {30, 30},
	"devices":  {30, 30},
	"vpn":      {20, 20},
	"servers":  {120, 120},
	"admin":    {60, 60},
}

func NewServer(svc *app.Service) *Server {
	s := &Server{
		svc:      svc,
		mux:      http.NewServeMux(),
		relays:   relay.NewHub(),
		limiters: make(map[string]*ratelimit.Limiter, len(routeLimits)),
	}
	for name, l := range routeLimits {
		s.limiters[name] = ratelimit.New(l.perMinute, l.burst)
	}
	s.routes()
	return s
}

// Handler returns the fully wrapped HTTP handler.
func (s *Server) Handler() http.Handler {
	return httpx.Chain(s.mux,
		httpx.WithRequestID,
		httpx.WithRecovery,
		httpx.WithAccessLog,
		httpx.WithSecurityHeaders,
	)
}

type handlerFunc func(w http.ResponseWriter, r *http.Request)
type userHandlerFunc func(w http.ResponseWriter, r *http.Request, user model.User)

func (s *Server) routes() {
	m := s.mux
	m.HandleFunc("GET /healthz", s.handleHealthz)

	m.HandleFunc("POST /api/v1/auth/register", s.rl("register", s.handleRegister))
	m.HandleFunc("POST /api/v1/auth/login", s.rl("login", s.handleLogin))
	m.HandleFunc("POST /api/v1/auth/refresh", s.rl("refresh", s.handleRefresh))

	m.HandleFunc("GET /api/v1/servers", s.rl("servers", s.authed(s.handleListServers)))
	m.HandleFunc("GET /api/v1/servers/{id}/health", s.rl("servers", s.authed(s.handleServerHealth)))

	m.HandleFunc("GET /api/v1/configs", s.rl("servers", s.authed(s.handlePersonalConfigs)))

	m.HandleFunc("POST /api/v1/devices", s.rl("devices", s.authed(s.handleCreateDevice)))
	m.HandleFunc("GET /api/v1/devices", s.rl("devices", s.authed(s.handleListDevices)))
	m.HandleFunc("DELETE /api/v1/devices/{id}", s.rl("devices", s.authed(s.handleDeleteDevice)))

	m.HandleFunc("POST /api/v1/vpn/connect", s.rl("vpn", s.authed(s.handleConnect)))
	m.HandleFunc("POST /api/v1/vpn/disconnect", s.rl("vpn", s.authed(s.handleDisconnect)))
	m.HandleFunc("GET /api/v1/vpn/config/{device_id}", s.rl("vpn", s.authed(s.handleConfig)))
	m.HandleFunc("GET /api/v1/vpn/relay/{device_id}", s.rl("vpn", s.authed(s.handleRelay)))

	m.HandleFunc("POST /api/v1/admin/servers", s.rl("admin", s.authed(s.handleAdminRegisterServer)))
	m.HandleFunc("POST /api/v1/admin/servers/{id}/status", s.rl("admin", s.authed(s.handleAdminServerStatus)))
	m.HandleFunc("POST /api/v1/admin/servers/{id}/health-sync", s.rl("admin", s.authed(s.handleAdminHealthSync)))
}

// rl applies the named per-IP rate limit before the handler.
func (s *Server) rl(name string, next http.HandlerFunc) http.HandlerFunc {
	limiter := s.limiters[name]
	return func(w http.ResponseWriter, r *http.Request) {
		if limiter != nil && !limiter.Allow(name+":"+httpx.ClientIP(r)) {
			w.Header().Set("Retry-After", "60")
			httpx.WriteError(w, r, http.StatusTooManyRequests, "rate_limited", "too many requests; slow down and retry shortly", "")
			return
		}
		next(w, r)
	}
}

// authed resolves the bearer access token to a user and terminates the request
// on any failure. Identity always comes from the token, never from the body.
func (s *Server) authed(next userHandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		raw := bearerToken(r)
		if raw == "" {
			httpx.WriteError(w, r, http.StatusUnauthorized, "unauthorized", "missing bearer token", "")
			return
		}
		user, err := s.svc.Authenticate(r.Context(), raw)
		if err != nil {
			writeAppError(w, r, err)
			return
		}
		next(w, r, user)
	}
}

func requesterIP(r *http.Request) string { return httpx.ClientIP(r) }

func bearerToken(r *http.Request) string {
	h := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(h) < 7 || !strings.EqualFold(h[:7], "bearer ") {
		return ""
	}
	return strings.TrimSpace(h[7:])
}

func decode(w http.ResponseWriter, r *http.Request, dst any) bool {
	if err := httpx.DecodeJSON(w, r, dst); err != nil {
		msg := "request body is not valid for this endpoint"
		if strings.Contains(err.Error(), "unknown field") {
			msg = "request contains an unknown field: " + err.Error()
		}
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_json", msg, "")
		return false
	}
	return true
}

func writeAppError(w http.ResponseWriter, r *http.Request, err error) {
	var appErr *app.Error
	if errors.As(err, &appErr) {
		httpx.WriteError(w, r, appErr.Status, appErr.Code, appErr.Message, appErr.Field)
		return
	}
	if errors.Is(err, context.Canceled) {
		return
	}
	// Unmapped errors are bugs or infrastructure failures. Log them with the
	// request id so a 500 in the client can always be traced to a cause.
	slog.Error("unhandled handler error", "request_id", httpx.RequestID(r), "method", r.Method, "path", r.URL.Path, "err", err)
	httpx.WriteError(w, r, http.StatusInternalServerError, "internal_error", "unexpected server error", "")
}
