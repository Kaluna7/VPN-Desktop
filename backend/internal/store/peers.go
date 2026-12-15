package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/aegisvpn/backend/internal/model"
)

const peerCols = `id::text, server_id::text, user_id::text, device_id::text, public_key, preshared_key, host(assigned_ip), state, session_id::text, locked_at, last_handshake_at, rx_bytes, tx_bytes, created_at`

func scanPeer(row interface{ Scan(dest ...any) error }) (model.Peer, error) {
	p, err := scanPeerRaw(row)
	if err != nil {
		return p, mapErr(err)
	}
	return p, nil
}

func scanPeerRaw(row interface{ Scan(dest ...any) error }) (model.Peer, error) {
	var p model.Peer
	err := row.Scan(&p.ID, &p.ServerID, &p.UserID, &p.DeviceID, &p.PublicKey, &p.PresharedKey, &p.AssignedIP, &p.State,
		&p.SessionID, &p.LockedAt, &p.LastHandshake, &p.RxBytes, &p.TxBytes, &p.CreatedAt)
	return p, err
}

// isPublicKeyConflict reports the one unique violation AllocatePeer can hit
// after locking the server row: the same key already has a peer on it.
func isPublicKeyConflict(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == "server_peers_server_id_public_key_key"
}

// AllocatePeer returns the device's peer on this server, creating it with the
// lowest free address in the server's subnet when absent, or reactivating a
// previously locked one. The server row is locked so concurrent allocations
// are serialised and can never hand out the same IP twice.
func (s *Store) AllocatePeer(ctx context.Context, serverID, deviceID, userID, publicKey, presharedKey string) (model.Peer, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return model.Peer{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var subnet, gatewayIP string
	var maxPeers int
	var status string
	err = tx.QueryRow(ctx,
		`SELECT subnet::text, host(gateway_ip), max_peers, status FROM vpn_servers WHERE id = $1 FOR UPDATE`,
		serverID).Scan(&subnet, &gatewayIP, &maxPeers, &status)
	if err != nil {
		return model.Peer{}, mapErr(err)
	}

	existing, err := scanPeer(tx.QueryRow(ctx,
		`SELECT `+peerCols+` FROM server_peers WHERE server_id = $1 AND device_id = $2 FOR UPDATE`,
		serverID, deviceID))
	switch {
	case err == nil:
		if existing.State != model.PeerRevoked && existing.PublicKey == publicKey {
			row := tx.QueryRow(ctx,
				`UPDATE server_peers SET locked_at = NULL, revoked_at = NULL WHERE id = $1 RETURNING `+peerCols, existing.ID)
			peer, err := scanPeer(row)
			if err != nil {
				return model.Peer{}, err
			}
			return peer, tx.Commit(ctx)
		}
		// Key changed or peer was revoked: replace the record with a new address.
		if _, err := tx.Exec(ctx, `DELETE FROM server_peers WHERE id = $1`, existing.ID); err != nil {
			return model.Peer{}, err
		}
	case !errors.Is(err, ErrNotFound):
		return model.Peer{}, err
	}

	// A desktop keypair outlives accounts and sign-ins, so the same key can be
	// attached to an older device row. A peer on this server already carrying it
	// is ours to replace when the owner matches; a key another account owns is a
	// conflict the client fixes by generating a new pair.
	var staleID, staleUser string
	err = tx.QueryRow(ctx,
		`SELECT id::text, user_id::text FROM server_peers WHERE server_id = $1 AND public_key = $2 FOR UPDATE`,
		serverID, publicKey).Scan(&staleID, &staleUser)
	switch {
	case err == nil:
		if staleUser != userID {
			return model.Peer{}, ErrPublicKeyInUse
		}
		if _, err := tx.Exec(ctx, `DELETE FROM server_peers WHERE id = $1`, staleID); err != nil {
			return model.Peer{}, err
		}
	case !errors.Is(err, pgx.ErrNoRows):
		return model.Peer{}, err
	}

	var active int
	if err := tx.QueryRow(ctx,
		`SELECT count(*) FROM server_peers WHERE server_id = $1 AND state = 'active'`, serverID).Scan(&active); err != nil {
		return model.Peer{}, err
	}
	if active >= maxPeers {
		return model.Peer{}, fmt.Errorf("server full: %d/%d peers", active, maxPeers)
	}

	rows, err := tx.Query(ctx, `SELECT host(assigned_ip) FROM server_peers WHERE server_id = $1`, serverID)
	if err != nil {
		return model.Peer{}, err
	}
	var used []string
	for rows.Next() {
		var ip string
		if err := rows.Scan(&ip); err != nil {
			rows.Close()
			return model.Peer{}, err
		}
		used = append(used, ip)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return model.Peer{}, err
	}

	ip, err := model.NextFreeIP(subnet, gatewayIP, used)
	if err != nil {
		return model.Peer{}, fmt.Errorf("allocate peer ip: %w", err)
	}

	row := tx.QueryRow(ctx,
		`INSERT INTO server_peers (server_id, user_id, device_id, public_key, preshared_key, assigned_ip, state)
		 VALUES ($1, $2, $3, $4, $5, $6::inet, 'active') RETURNING `+peerCols,
		serverID, userID, deviceID, publicKey, presharedKey, ip)
	peer, err := scanPeerRaw(row)
	if err != nil {
		if isPublicKeyConflict(err) {
			return model.Peer{}, ErrPublicKeyInUse
		}
		return model.Peer{}, mapErr(err)
	}
	if err := tx.Commit(ctx); err != nil {
		return model.Peer{}, err
	}
	return peer, nil
}

// ActivatePeer marks the peer as the device's live session and stores the new
// session id.
func (s *Store) ActivatePeer(ctx context.Context, peerID, sessionID string) error {
	_, err := s.pool.Exec(ctx,
		`UPDATE server_peers SET state = 'active', session_id = $2, locked_at = NULL, revoked_at = NULL WHERE id = $1`,
		peerID, sessionID)
	return err
}

// LockPeer keeps the address reserved but disables the session.
func (s *Store) LockPeer(ctx context.Context, peerID string) error {
	_, err := s.pool.Exec(ctx,
		`UPDATE server_peers SET locked_at = now(), session_id = NULL WHERE id = $1 AND revoked_at IS NULL`, peerID)
	return err
}

// LockOtherPeers locks every active peer of a device except on keepServerID,
// returning those peers so the caller can remove them from their gateways.
func (s *Store) LockOtherPeers(ctx context.Context, deviceID, keepServerID string) ([]model.Peer, error) {
	rows, err := s.pool.Query(ctx,
		`UPDATE server_peers SET locked_at = now(), session_id = NULL
		 WHERE device_id = $1 AND server_id <> $2 AND state = 'active' AND locked_at IS NULL
		 RETURNING `+peerCols, deviceID, keepServerID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Peer
	for rows.Next() {
		p, err := scanPeer(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// RevokePeersForDevice revokes all peers of a device and returns them so their
// gateways can be cleaned up first.
func (s *Store) RevokePeersForDevice(ctx context.Context, deviceID string) ([]model.Peer, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT `+peerCols+` FROM server_peers WHERE device_id = $1 ORDER BY server_id`, deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Peer
	for rows.Next() {
		p, err := scanPeer(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if _, err := s.pool.Exec(ctx,
		`UPDATE server_peers SET state = 'revoked', revoked_at = now(), session_id = NULL WHERE device_id = $1`,
		deviceID); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Store) PeersByDevice(ctx context.Context, deviceID string) ([]model.Peer, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+peerCols+` FROM server_peers WHERE device_id = $1 ORDER BY server_id`, deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Peer
	for rows.Next() {
		p, err := scanPeer(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// ActivePeerForDevice returns the peer backing the device's live session.
func (s *Store) ActivePeerForDevice(ctx context.Context, userID, deviceID string) (model.Peer, error) {
	return scanPeer(s.pool.QueryRow(ctx,
		`SELECT `+peerCols+` FROM server_peers
		 WHERE device_id = $1 AND user_id = $2 AND state = 'active' AND locked_at IS NULL
		 ORDER BY created_at LIMIT 1`, deviceID, userID))
}

func (s *Store) PeerByDeviceAndServer(ctx context.Context, deviceID, serverID string) (model.Peer, error) {
	return scanPeer(s.pool.QueryRow(ctx,
		`SELECT `+peerCols+` FROM server_peers WHERE device_id = $1 AND server_id = $2`, deviceID, serverID))
}

// StalePeers lists peers whose device has not connected since cutoff.
func (s *Store) StalePeers(ctx context.Context, cutoff time.Time) ([]model.Peer, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT `+peerCols+` FROM server_peers
		 WHERE state = 'active' AND revoked_at IS NULL
		   AND COALESCE(locked_at, created_at) < $1
		   AND (last_handshake_at IS NULL OR last_handshake_at < $1)`, cutoff)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Peer
	for rows.Next() {
		p, err := scanPeer(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// PrunePeer deletes a revoked peer row, freeing its address.
func (s *Store) PrunePeer(ctx context.Context, peerID string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM server_peers WHERE id = $1 AND state = 'revoked'`, peerID)
	return err
}
