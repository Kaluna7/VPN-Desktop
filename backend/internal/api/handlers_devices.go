package api

import (
	"net/http"
	"time"

	"github.com/aegisvpn/backend/internal/app"
	"github.com/aegisvpn/backend/internal/httpx"
	"github.com/aegisvpn/backend/internal/model"
)

type deviceJSON struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Platform   string     `json:"platform"`
	PublicKey  string     `json:"public_key"`
	LastSeenAt *time.Time `json:"last_seen_at"`
	RevokedAt  *time.Time `json:"revoked_at"`
	CreatedAt  time.Time  `json:"created_at"`
}

func toDeviceJSON(d model.Device) deviceJSON {
	return deviceJSON{
		ID:         d.ID,
		Name:       d.Name,
		Platform:   d.Platform,
		PublicKey:  d.PublicKey,
		LastSeenAt: d.LastSeenAt,
		RevokedAt:  d.RevokedAt,
		CreatedAt:  d.CreatedAt,
	}
}

type createDeviceRequest struct {
	Name       string  `json:"name"`
	Platform   string  `json:"platform"`
	PublicKey  string  `json:"public_key"`
	PrivateKey *string `json:"private_key"`
}

func (s *Server) handleCreateDevice(w http.ResponseWriter, r *http.Request, user model.User) {
	var req createDeviceRequest
	if !decode(w, r, &req) {
		return
	}
	res, err := s.svc.CreateDevice(r.Context(), user.ID, app.DeviceInput{
		Name:       req.Name,
		Platform:   req.Platform,
		PublicKey:  req.PublicKey,
		PrivateKey: req.PrivateKey,
	}, requesterIP(r))
	if err != nil {
		writeAppError(w, r, err)
		return
	}
	status := http.StatusOK
	if res.Created {
		status = http.StatusCreated
	}
	httpx.WriteJSON(w, status, map[string]any{
		"device":       toDeviceJSON(res.Device),
		"device_token": res.DeviceToken,
		"created":      res.Created,
	})
}

type deviceListJSON struct {
	deviceJSON
	Peers []app.PeerView `json:"peers"`
}

func (s *Server) handleListDevices(w http.ResponseWriter, r *http.Request, user model.User) {
	views, err := s.svc.ListDevices(r.Context(), user.ID)
	if err != nil {
		writeAppError(w, r, err)
		return
	}
	out := make([]deviceListJSON, 0, len(views))
	for _, v := range views {
		out = append(out, deviceListJSON{deviceJSON: toDeviceJSON(v.Device), Peers: v.Peers})
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"devices": out})
}

func (s *Server) handleDeleteDevice(w http.ResponseWriter, r *http.Request, user model.User) {
	if err := s.svc.RevokeDevice(r.Context(), user.ID, r.PathValue("id"), requesterIP(r)); err != nil {
		writeAppError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
