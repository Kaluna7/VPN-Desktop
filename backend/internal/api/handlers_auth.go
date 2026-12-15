package api

import (
	"net/http"

	"github.com/aegisvpn/backend/internal/app"
	"github.com/aegisvpn/backend/internal/httpx"
	"github.com/aegisvpn/backend/internal/model"
)

type userJSON struct {
	ID          string `json:"id"`
	Email       string `json:"email"`
	DisplayName string `json:"display_name"`
	Role        string `json:"role"`
}

func toUserJSON(u model.User) userJSON {
	return userJSON{ID: u.ID, Email: u.Email, DisplayName: u.DisplayName, Role: u.Role}
}

type registerRequest struct {
	Email       string `json:"email"`
	Password    string `json:"password"`
	DisplayName string `json:"display_name"`
}

type loginRequest struct {
	Email    string           `json:"email"`
	Password string           `json:"password"`
	Device   *app.DeviceInput `json:"device"`
}

type refreshRequest struct {
	RefreshToken string `json:"refresh_token"`
}

type authResponse struct {
	User         userJSON `json:"user"`
	AccessToken  string   `json:"access_token"`
	RefreshToken string   `json:"refresh_token"`
	ExpiresIn    int      `json:"expires_in"`
	DeviceID     string   `json:"device_id,omitempty"`
	DeviceToken  string   `json:"device_token,omitempty"`
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	httpx.WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	var req registerRequest
	if !decode(w, r, &req) {
		return
	}
	res, err := s.svc.Register(r.Context(), app.RegisterInput{
		Email:       req.Email,
		Password:    req.Password,
		DisplayName: req.DisplayName,
		UserAgent:   r.UserAgent(),
		IP:          requesterIP(r),
	})
	if err != nil {
		writeAppError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusCreated, authResponse{
		User:         toUserJSON(res.User),
		AccessToken:  res.AccessToken,
		RefreshToken: res.RefreshToken,
		ExpiresIn:    res.ExpiresIn,
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if !decode(w, r, &req) {
		return
	}
	res, err := s.svc.Login(r.Context(), app.LoginInput{
		Email:     req.Email,
		Password:  req.Password,
		Device:    req.Device,
		UserAgent: r.UserAgent(),
		IP:        requesterIP(r),
	})
	if err != nil {
		writeAppError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, authResponse{
		User:         toUserJSON(res.User),
		AccessToken:  res.AccessToken,
		RefreshToken: res.RefreshToken,
		ExpiresIn:    res.ExpiresIn,
		DeviceID:     res.DeviceID,
		DeviceToken:  res.DeviceToken,
	})
}

func (s *Server) handleRefresh(w http.ResponseWriter, r *http.Request) {
	var req refreshRequest
	if !decode(w, r, &req) {
		return
	}
	res, err := s.svc.Refresh(r.Context(), req.RefreshToken, r.UserAgent(), requesterIP(r))
	if err != nil {
		writeAppError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, authResponse{
		User:         toUserJSON(res.User),
		AccessToken:  res.AccessToken,
		RefreshToken: res.RefreshToken,
		ExpiresIn:    res.ExpiresIn,
	})
}
