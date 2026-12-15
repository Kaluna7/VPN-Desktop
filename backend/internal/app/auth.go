package app

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/aegisvpn/backend/internal/auth"
	"github.com/aegisvpn/backend/internal/model"
	"github.com/aegisvpn/backend/internal/store"
)

const (
	maxFailedLogins = 5
	lockDuration    = 15 * time.Minute
)

type RegisterInput struct {
	Email       string
	Password    string
	DisplayName string
	UserAgent   string
	IP          string
}

type DeviceInput struct {
	Name       string  `json:"name"`
	Platform   string  `json:"platform"`
	PublicKey  string  `json:"public_key"`
	PrivateKey *string `json:"private_key"`
}

type LoginInput struct {
	Email     string
	Password  string
	Device    *DeviceInput
	UserAgent string
	IP        string
}

type AuthResult struct {
	User         model.User
	AccessToken  string
	RefreshToken string
	ExpiresIn    int
	DeviceID     string
	DeviceToken  string
}

var dummyHash = sync.OnceValue(func() string {
	h, err := auth.HashPassword("timing-equalization-placeholder")
	if err != nil {
		return ""
	}
	return h
})

func validatePassword(pw string) error {
	if len(pw) < 12 {
		return invalid("password", "password must be at least 12 characters")
	}
	if len(pw) > 256 {
		return invalid("password", "password must be at most 256 characters")
	}
	return nil
}

func (s *Service) Register(ctx context.Context, in RegisterInput) (AuthResult, error) {
	email := trimLower(in.Email)
	if !model.ValidEmail(email) {
		return AuthResult{}, invalid("email", "enter a valid email address")
	}
	if err := validatePassword(in.Password); err != nil {
		return AuthResult{}, err
	}
	displayName := strings.TrimSpace(in.DisplayName)
	if displayName == "" {
		displayName = email[:strings.IndexByte(email, '@')]
	}
	if len([]rune(displayName)) > 80 {
		return AuthResult{}, invalid("display_name", "display name must be at most 80 characters")
	}

	hash, err := auth.HashPassword(in.Password)
	if err != nil {
		return AuthResult{}, fmt.Errorf("hash password: %w", err)
	}
	user, err := s.store.CreateUser(ctx, email, hash, displayName)
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			return AuthResult{}, conflict("email_taken", "an account with this email already exists")
		}
		return AuthResult{}, err
	}

	res, err := s.startSession(ctx, user, newUUID(), in.UserAgent, in.IP)
	if err != nil {
		return AuthResult{}, err
	}
	s.auditOK(ctx, user.ID, in.IP, "auth.register", "user", user.ID, map[string]any{"email": email})
	return res, nil
}

func (s *Service) Login(ctx context.Context, in LoginInput) (AuthResult, error) {
	email := trimLower(in.Email)
	generic := unauthorized("invalid_credentials", "email or password is incorrect")

	user, err := s.store.UserByEmail(ctx, email)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			if _, verr := auth.VerifyPassword(dummyHash(), in.Password); verr != nil {
				return AuthResult{}, fmt.Errorf("verify password: %w", verr)
			}
			s.auditFail(ctx, "", in.IP, "auth.login", "user", "", map[string]any{"email": email, "reason": "unknown_email"})
			return AuthResult{}, generic
		}
		return AuthResult{}, err
	}
	if user.DisabledAt != nil {
		return AuthResult{}, forbidden("account disabled")
	}
	if user.LockedUntil != nil && s.now().Before(*user.LockedUntil) {
		return AuthResult{}, fail(http.StatusLocked, "account_locked", "too many failed attempts; try again later", "")
	}

	ok, err := auth.VerifyPassword(user.PasswordHash, in.Password)
	if err != nil {
		return AuthResult{}, fmt.Errorf("verify password: %w", err)
	}
	if !ok {
		failures := user.FailedLogins + 1
		var lockedUntil *time.Time
		if failures >= maxFailedLogins {
			until := s.now().Add(lockDuration)
			lockedUntil = &until
			failures = 0
		}
		if err := s.store.SetLoginState(ctx, user.ID, failures, lockedUntil); err != nil {
			return AuthResult{}, err
		}
		s.auditFail(ctx, user.ID, in.IP, "auth.login", "user", user.ID, map[string]any{"reason": "wrong_password"})
		if lockedUntil != nil {
			return AuthResult{}, fail(http.StatusLocked, "account_locked", "too many failed attempts; try again in 15 minutes", "")
		}
		return AuthResult{}, generic
	}

	if user.FailedLogins != 0 || user.LockedUntil != nil {
		if err := s.store.SetLoginState(ctx, user.ID, 0, nil); err != nil {
			return AuthResult{}, err
		}
	}

	res, err := s.startSession(ctx, user, newUUID(), in.UserAgent, in.IP)
	if err != nil {
		return AuthResult{}, err
	}

	if in.Device != nil {
		device, token, _, err := s.upsertDevice(ctx, user.ID, *in.Device, in.IP)
		if err != nil {
			return AuthResult{}, err
		}
		res.DeviceID = device.ID
		res.DeviceToken = token
	}

	s.auditOK(ctx, user.ID, in.IP, "auth.login", "user", user.ID, map[string]any{"device_id": res.DeviceID})
	return res, nil
}

func (s *Service) startSession(ctx context.Context, user model.User, familyID, userAgent, ip string) (AuthResult, error) {
	refresh, refreshHash, err := auth.NewOpaqueToken()
	if err != nil {
		return AuthResult{}, err
	}
	access, expiresIn, err := s.tokens.Issue(user.ID, user.Role)
	if err != nil {
		return AuthResult{}, err
	}
	if _, err := s.store.CreateSession(ctx, user.ID, familyID, refreshHash, truncate(userAgent, 200), ip, s.now().Add(s.refreshTTL)); err != nil {
		return AuthResult{}, err
	}
	return AuthResult{User: user, AccessToken: access, RefreshToken: refresh, ExpiresIn: expiresIn}, nil
}

// Refresh rotates a refresh token. Reuse of an already rotated token is treated
// as theft: the whole session family is revoked immediately.
func (s *Service) Refresh(ctx context.Context, refreshToken, userAgent, ip string) (AuthResult, error) {
	if strings.TrimSpace(refreshToken) == "" {
		return AuthResult{}, unauthorized("unauthorized", "refresh token required")
	}
	sess, err := s.store.SessionByHash(ctx, auth.HashToken(refreshToken))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return AuthResult{}, unauthorized("unauthorized", "refresh token is not valid")
		}
		return AuthResult{}, err
	}
	if sess.RevokedAt != nil || sess.ReplacedBy != nil {
		if err := s.store.RevokeFamily(ctx, sess.FamilyID); err != nil {
			return AuthResult{}, err
		}
		s.auditFail(ctx, sess.UserID, ip, "auth.refresh", "session", sess.ID, map[string]any{"reason": "reuse_detected"})
		return AuthResult{}, unauthorized("token_reused", "refresh token reuse detected; sign in again")
	}
	if s.now().After(sess.ExpiresAt) {
		return AuthResult{}, unauthorized("token_expired", "refresh token expired")
	}

	user, err := s.store.UserByID(ctx, sess.UserID)
	if err != nil {
		return AuthResult{}, err
	}
	if user.DisabledAt != nil {
		return AuthResult{}, forbidden("account disabled")
	}

	nextRaw, nextHash, err := auth.NewOpaqueToken()
	if err != nil {
		return AuthResult{}, err
	}
	if _, err := s.store.RotateSession(ctx, sess.ID, user.ID, sess.FamilyID, nextHash, truncate(userAgent, 200), ip, s.now().Add(s.refreshTTL)); err != nil {
		return AuthResult{}, err
	}
	access, expiresIn, err := s.tokens.Issue(user.ID, user.Role)
	if err != nil {
		return AuthResult{}, err
	}
	return AuthResult{User: user, AccessToken: access, RefreshToken: nextRaw, ExpiresIn: expiresIn}, nil
}

// Authenticate resolves a bearer access token to a live user.
func (s *Service) Authenticate(ctx context.Context, accessToken string) (model.User, error) {
	claims, err := s.tokens.Parse(accessToken)
	if err != nil {
		return model.User{}, unauthorized("unauthorized", "access token is not valid")
	}
	user, err := s.store.UserByID(ctx, claims.Subject)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return model.User{}, unauthorized("unauthorized", "account no longer exists")
		}
		return model.User{}, err
	}
	if user.DisabledAt != nil {
		return model.User{}, forbidden("account disabled")
	}
	return user, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
