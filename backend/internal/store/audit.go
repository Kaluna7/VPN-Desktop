package store

import (
	"context"
	"encoding/json"

	"github.com/aegisvpn/backend/internal/model"
)

// InsertAudit appends a security event. Detail must never contain secrets,
// tokens or key material; callers are responsible for redacting.
func (s *Store) InsertAudit(ctx context.Context, e model.AuditEntry) error {
	detail := e.Detail
	if detail == nil {
		detail = map[string]any{}
	}
	raw, err := json.Marshal(detail)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx,
		`INSERT INTO audit_log (actor_user_id, actor_ip, action, target_type, target_id, outcome, detail)
		 VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb)`,
		e.ActorUserID, e.ActorIP, e.Action, e.TargetType, e.TargetID, e.Outcome, string(raw))
	return err
}
