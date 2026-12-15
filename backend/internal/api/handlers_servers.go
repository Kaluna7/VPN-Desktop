package api

import (
	"net/http"

	"github.com/aegisvpn/backend/internal/app"
	"github.com/aegisvpn/backend/internal/httpx"
	"github.com/aegisvpn/backend/internal/model"
)

func (s *Server) handleListServers(w http.ResponseWriter, r *http.Request, user model.User) {
	includeDisabled := user.Role == model.RoleAdmin && r.URL.Query().Get("include_disabled") == "true"
	servers, err := s.svc.ListServers(r.Context(), includeDisabled)
	if err != nil {
		writeAppError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"servers": app.ToViews(servers)})
}

func (s *Server) handleServerHealth(w http.ResponseWriter, r *http.Request, _ model.User) {
	id := r.PathValue("id")
	health, err := s.svc.ServerHealth(r.Context(), id)
	if err != nil {
		writeAppError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, health)
}
