package api

import (
	"net/http"

	"github.com/aegisvpn/backend/internal/app"
	"github.com/aegisvpn/backend/internal/httpx"
	"github.com/aegisvpn/backend/internal/model"
)

func requireAdmin(w http.ResponseWriter, r *http.Request, user model.User) bool {
	if user.Role != model.RoleAdmin {
		httpx.WriteError(w, r, http.StatusForbidden, "forbidden", "administrator role required", "")
		return false
	}
	return true
}

func (s *Server) handleAdminRegisterServer(w http.ResponseWriter, r *http.Request, user model.User) {
	if !requireAdmin(w, r, user) {
		return
	}
	var req app.ServerInput
	if !decode(w, r, &req) {
		return
	}
	created, err := s.svc.RegisterServer(r.Context(), user.ID, req, requesterIP(r))
	if err != nil {
		writeAppError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusCreated, map[string]any{"server": app.ToView(created)})
}

type serverStatusRequest struct {
	Status      string `json:"status"`
	StatusField string `json:"status_field"`
}

func (s *Server) handleAdminServerStatus(w http.ResponseWriter, r *http.Request, user model.User) {
	if !requireAdmin(w, r, user) {
		return
	}
	var req serverStatusRequest
	if !decode(w, r, &req) {
		return
	}
	if err := s.svc.SetServerStatus(r.Context(), user.ID, r.PathValue("id"), req.Status, req.StatusField, requesterIP(r)); err != nil {
		writeAppError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"updated": true})
}

func (s *Server) handleAdminHealthSync(w http.ResponseWriter, r *http.Request, user model.User) {
	if !requireAdmin(w, r, user) {
		return
	}
	health, err := s.svc.SyncServerHealth(r.Context(), r.PathValue("id"))
	if err != nil {
		writeAppError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"health": health})
}
