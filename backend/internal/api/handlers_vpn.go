package api

import (
	"net/http"

	"github.com/aegisvpn/backend/internal/httpx"
	"github.com/aegisvpn/backend/internal/model"
)

type connectRequest struct {
	DeviceID string `json:"device_id"`
	ServerID string `json:"server_id"`
}

type disconnectRequest struct {
	DeviceID  string `json:"device_id"`
	SessionID string `json:"session_id"`
}

func deviceTokenHeader(r *http.Request) string {
	return r.Header.Get("X-Device-Token")
}

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request, user model.User) {
	var req connectRequest
	if !decode(w, r, &req) {
		return
	}
	res, err := s.svc.Connect(r.Context(), user.ID, req.DeviceID, req.ServerID, deviceTokenHeader(r), requesterIP(r))
	if err != nil {
		writeAppError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, res)
}

func (s *Server) handleDisconnect(w http.ResponseWriter, r *http.Request, user model.User) {
	var req disconnectRequest
	if !decode(w, r, &req) {
		return
	}
	if err := s.svc.Disconnect(r.Context(), user.ID, req.DeviceID, req.SessionID, deviceTokenHeader(r), requesterIP(r)); err != nil {
		writeAppError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"disconnected": true})
}

func (s *Server) handleConfig(w http.ResponseWriter, r *http.Request, user model.User) {
	res, err := s.svc.ActiveConfig(r.Context(), user.ID, r.PathValue("device_id"), deviceTokenHeader(r))
	if err != nil {
		writeAppError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, res)
}
