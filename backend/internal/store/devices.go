package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"

	"github.com/aegisvpn/backend/internal/model"
)

const deviceCols = `id::text, user_id::text, name, platform, public_key, device_token_hash, last_seen_at, revoked_at, created_at`

func scanDevice(row interface{ Scan(dest ...any) error }) (model.Device, error) {
	var d model.Device
	err := row.Scan(&d.ID, &d.UserID, &d.Name, &d.Platform, &d.PublicKey, &d.DeviceTokenHash, &d.LastSeenAt, &d.RevokedAt, &d.CreatedAt)
	return d, mapErr(err)
}

// UpsertDevice registers a device or refreshes its token if the same public
// key was already registered by this user. The bool reports whether it was new.
func (s *Store) UpsertDevice(ctx context.Context, userID, name, platform, publicKey, tokenHash string) (model.Device, bool, error) {
	// A keypair identifies one device: refuse a key another account already
	// registered, otherwise the two accounts would fight over the same peer.
	var owner string
	err := s.pool.QueryRow(ctx,
		`SELECT user_id::text FROM devices WHERE public_key = $1 AND user_id <> $2 LIMIT 1`,
		publicKey, userID).Scan(&owner)
	switch {
	case err == nil:
		return model.Device{}, false, ErrPublicKeyInUse
	case !errors.Is(err, pgx.ErrNoRows):
		return model.Device{}, false, err
	}

	row := s.pool.QueryRow(ctx,
		`INSERT INTO devices (user_id, name, platform, public_key, device_token_hash)
		 VALUES ($1, $2, $3, $4, $5)
		 ON CONFLICT (user_id, public_key) DO UPDATE
		   SET name = EXCLUDED.name,
		       platform = EXCLUDED.platform,
		       device_token_hash = EXCLUDED.device_token_hash,
		       revoked_at = NULL,
		       last_seen_at = now()
		 RETURNING `+deviceCols+`, (xmax = 0) AS inserted`,
		userID, name, platform, publicKey, tokenHash)
	var d model.Device
	var inserted bool
	err = row.Scan(&d.ID, &d.UserID, &d.Name, &d.Platform, &d.PublicKey, &d.DeviceTokenHash, &d.LastSeenAt, &d.RevokedAt, &d.CreatedAt, &inserted)
	if err != nil {
		return model.Device{}, false, mapErr(err)
	}
	return d, inserted, nil
}

func (s *Store) ListDevices(ctx context.Context, userID string) ([]model.Device, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+deviceCols+` FROM devices WHERE user_id = $1 ORDER BY created_at`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Device
	for rows.Next() {
		d, err := scanDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Store) DeviceByID(ctx context.Context, id string) (model.Device, error) {
	if !isUUID(id) {
		return model.Device{}, ErrNotFound
	}
	return scanDevice(s.pool.QueryRow(ctx, `SELECT `+deviceCols+` FROM devices WHERE id = $1`, id))
}

func (s *Store) DeviceByTokenHash(ctx context.Context, hash string) (model.Device, error) {
	return scanDevice(s.pool.QueryRow(ctx, `SELECT `+deviceCols+` FROM devices WHERE device_token_hash = $1`, hash))
}

func (s *Store) TouchDevice(ctx context.Context, id string) error {
	_, err := s.pool.Exec(ctx, `UPDATE devices SET last_seen_at = now() WHERE id = $1`, id)
	return err
}

// RevokeDevice marks the device revoked and clears its token. Ownership is
// enforced in SQL, so another user's ID simply matches no row.
func (s *Store) RevokeDevice(ctx context.Context, userID, deviceID string) (model.Device, error) {
	row := s.pool.QueryRow(ctx,
		`UPDATE devices SET revoked_at = now(), device_token_hash = NULL
		 WHERE id = $1 AND user_id = $2 RETURNING `+deviceCols,
		deviceID, userID)
	return scanDevice(row)
}
