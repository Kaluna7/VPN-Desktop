package store

import (
	"context"
	"fmt"
	"time"

	"github.com/aegisvpn/backend/internal/model"
)

const userCols = `id::text, email::text, password_hash, display_name, role, disabled_at, failed_logins, locked_until, created_at`

func scanUser(row interface{ Scan(dest ...any) error }) (model.User, error) {
	var u model.User
	err := row.Scan(&u.ID, &u.Email, &u.PasswordHash, &u.DisplayName, &u.Role, &u.DisabledAt, &u.FailedLogins, &u.LockedUntil, &u.CreatedAt)
	return u, mapErr(err)
}

func (s *Store) CreateUser(ctx context.Context, email, passwordHash, displayName string) (model.User, error) {
	row := s.pool.QueryRow(ctx,
		`INSERT INTO users (email, password_hash, display_name) VALUES ($1, $2, $3) RETURNING `+userCols,
		email, passwordHash, displayName)
	u, err := scanUser(row)
	if err != nil {
		if err == ErrConflict {
			return model.User{}, fmt.Errorf("%w: email already registered", ErrConflict)
		}
		return model.User{}, err
	}
	return u, nil
}

func (s *Store) UserByEmail(ctx context.Context, email string) (model.User, error) {
	return scanUser(s.pool.QueryRow(ctx, `SELECT `+userCols+` FROM users WHERE email = $1`, email))
}

func (s *Store) UserByID(ctx context.Context, id string) (model.User, error) {
	return scanUser(s.pool.QueryRow(ctx, `SELECT `+userCols+` FROM users WHERE id = $1`, id))
}

func (s *Store) SetLoginState(ctx context.Context, userID string, failed int, lockedUntil *time.Time) error {
	_, err := s.pool.Exec(ctx,
		`UPDATE users SET failed_logins = $2, locked_until = $3, updated_at = now() WHERE id = $1`,
		userID, failed, lockedUntil)
	return err
}

const sessionCols = `id::text, user_id::text, family_id::text, refresh_hash, expires_at, replaced_by::text, revoked_at, created_at`

func scanSession(row interface{ Scan(dest ...any) error }) (model.Session, error) {
	var sess model.Session
	err := row.Scan(&sess.ID, &sess.UserID, &sess.FamilyID, &sess.RefreshHash, &sess.ExpiresAt, &sess.ReplacedBy, &sess.RevokedAt, &sess.CreatedAt)
	return sess, mapErr(err)
}

func (s *Store) CreateSession(ctx context.Context, userID, familyID, refreshHash, userAgent, ip string, expiresAt time.Time) (model.Session, error) {
	row := s.pool.QueryRow(ctx,
		`INSERT INTO sessions (user_id, family_id, refresh_hash, user_agent, ip_addr, expires_at)
		 VALUES ($1, $2, $3, $4, $5, $6) RETURNING `+sessionCols,
		userID, familyID, refreshHash, userAgent, ip, expiresAt)
	return scanSession(row)
}

func (s *Store) SessionByHash(ctx context.Context, hash string) (model.Session, error) {
	return scanSession(s.pool.QueryRow(ctx, `SELECT `+sessionCols+` FROM sessions WHERE refresh_hash = $1`, hash))
}

// RotateSession atomically records the replacement and inserts the new session
// row. The old row keeps its hash so reuse of the old token is detectable.
func (s *Store) RotateSession(ctx context.Context, oldID, userID, familyID, newHash, userAgent, ip string, expiresAt time.Time) (model.Session, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return model.Session{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	row := tx.QueryRow(ctx,
		`INSERT INTO sessions (user_id, family_id, refresh_hash, user_agent, ip_addr, expires_at)
		 VALUES ($1, $2, $3, $4, $5, $6) RETURNING `+sessionCols,
		userID, familyID, newHash, userAgent, ip, expiresAt)
	next, err := scanSession(row)
	if err != nil {
		return model.Session{}, err
	}
	if _, err := tx.Exec(ctx, `UPDATE sessions SET replaced_by = $2 WHERE id = $1 AND replaced_by IS NULL`, oldID, next.ID); err != nil {
		return model.Session{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return model.Session{}, err
	}
	return next, nil
}

// RevokeFamily kills every token descended from one login.
func (s *Store) RevokeFamily(ctx context.Context, familyID string) error {
	_, err := s.pool.Exec(ctx, `UPDATE sessions SET revoked_at = now() WHERE family_id = $1 AND revoked_at IS NULL`, familyID)
	return err
}
