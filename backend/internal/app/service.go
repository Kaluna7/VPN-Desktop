package app

import (
	"context"
	"log/slog"
	"strings"
	"time"

	"github.com/aegisvpn/backend/internal/auth"
	"github.com/aegisvpn/backend/internal/gateway"
	"github.com/aegisvpn/backend/internal/model"
	"github.com/aegisvpn/backend/internal/store"
)

type Service struct {
	store      *store.Store
	tokens     *auth.TokenIssuer
	gw         gateway.Transport
	now        func() time.Time
	refreshTTL time.Duration
	staleAfter time.Duration
	// PersonalDir is where configs stored for single users live; empty for none.
	PersonalDir string
}

func NewService(st *store.Store, tokens *auth.TokenIssuer, gw gateway.Transport, refreshTTL, staleAfter time.Duration) *Service {
	return &Service{
		store:      st,
		tokens:     tokens,
		gw:         gw,
		now:        time.Now,
		refreshTTL: refreshTTL,
		staleAfter: staleAfter,
	}
}

// audit records a security event. A failed audit write is logged but never
// fails the caller's request; the primary action already happened.
func (s *Service) audit(ctx context.Context, entry model.AuditEntry) {
	if err := s.store.InsertAudit(ctx, entry); err != nil {
		slog.Error("audit write failed", "action", entry.Action, "err", err)
	}
}

func (s *Service) auditOK(ctx context.Context, userID, ip, action, targetType, targetID string, detail map[string]any) {
	var actor *string
	if userID != "" {
		actor = &userID
	}
	s.audit(ctx, model.AuditEntry{
		ActorUserID: actor,
		ActorIP:     ip,
		Action:      action,
		TargetType:  targetType,
		TargetID:    targetID,
		Outcome:     "success",
		Detail:      detail,
	})
}

func (s *Service) auditFail(ctx context.Context, userID, ip, action, targetType, targetID string, detail map[string]any) {
	var actor *string
	if userID != "" {
		actor = &userID
	}
	s.audit(ctx, model.AuditEntry{
		ActorUserID: actor,
		ActorIP:     ip,
		Action:      action,
		TargetType:  targetType,
		TargetID:    targetID,
		Outcome:     "failure",
		Detail:      detail,
	})
}

func trimLower(s string) string { return strings.ToLower(strings.TrimSpace(s)) }
