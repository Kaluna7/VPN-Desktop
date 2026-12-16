package api

import (
	"net/http"

	"github.com/aegisvpn/backend/internal/httpx"
	"github.com/aegisvpn/backend/internal/model"
	"github.com/aegisvpn/backend/internal/relay"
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

// handleRelay turns the request into a packet relay to the gateway this device
// is connected to. The target comes from the session, never from the caller.
func (s *Server) handleRelay(w http.ResponseWriter, r *http.Request, user model.User) {
	deviceID := r.PathValue("device_id")
	gateway, err := s.svc.RelayTarget(r.Context(), user.ID, deviceID, deviceTokenHeader(r))
	if err != nil {
		writeAppError(w, r, err)
		return
	}
	if !relay.Wanted(r) {
		w.Header().Set("Upgrade", relay.Protocol)
		httpx.WriteError(w, r, http.StatusUpgradeRequired, "upgrade_required", "this endpoint only speaks "+relay.Protocol, "")
		return
	}
	if err := s.relays.Serve(w, deviceID, gateway); err != nil {
		writeAppError(w, r, err)
	}
}
