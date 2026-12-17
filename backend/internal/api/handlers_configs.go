package api

import (
	"net/http"

	"github.com/aegisvpn/backend/internal/httpx"
	"github.com/aegisvpn/backend/internal/model"
	"github.com/aegisvpn/backend/internal/personal"
)

// handlePersonalConfigs returns the configs stored for the signed-in user. They
// hold private keys, so the account comes from the token and nothing is cached.
func (s *Server) handlePersonalConfigs(w http.ResponseWriter, r *http.Request, user model.User) {
	configs, err := personal.Load(s.svc.PersonalDir, user.ID)
	if err != nil {
		writeAppError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"configs": configs})
}
