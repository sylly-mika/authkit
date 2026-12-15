package authkit

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/sylly-mika/authkit/db"
	"github.com/sylly-mika/authkit/internal/events"
	"github.com/sylly-mika/authkit/session"
)

// ListSessions is the caller's open sessions, newest first, with the one the
// token names marked Current, and their count. A bare pinned connection is fine.
func (s *Service) ListSessions(ctx context.Context, q db.Querier, c *Claims, limit, offset int) ([]Session, int, error) {
	q = s.names.Q(q)
	list, total, err := session.ListOpen(ctx, q, c.Subject, s.now(), limit, offset)
	for i := range list {
		list[i].Current = list[i].ID == c.SessionID
	}
	return list, total, err
}

// ListSessionsOf is the principal's open sessions, newest first, none marked Current, and their count; the app authorises the caller.
func (s *Service) ListSessionsOf(ctx context.Context, q db.Querier, principal uuid.UUID, limit, offset int) ([]Session, int, error) {
	return session.ListOpen(ctx, s.names.Q(q), principal, s.now(), limit, offset)
}

// RevokeSession ends one of the caller's own open sessions and logs revoked
// with the caller's scope; ErrSessionEnded when there is no such open session.
func (s *Service) RevokeSession(ctx context.Context, q db.Querier, c *Claims, id uuid.UUID, m Meta) (Result, error) {
	q = s.names.Q(q)
	if err := db.RequireTx(q); err != nil {
		return Result{}, err
	}
	m = m.clean()
	now := s.now()
	revoked, err := session.RevokeOpen(ctx, q, id, c.Subject, ReasonUser, now)
	if err != nil {
		return Result{}, err
	}
	if !revoked {
		return Result{Refusal: ErrSessionEnded}, nil
	}
	caller, err := session.Load(ctx, q, c.SessionID, c.Subject)
	if err != nil {
		return Result{}, err
	}
	return Result{}, s.record(ctx, q, now, SourceRevokeSession, events.Event{PrincipalID: &c.Subject, SessionID: &id, ScopeID: caller.ScopeID,
		Audience: c.Audience, Result: ResultRevoked, IP: m.IP, UserAgent: m.UserAgent})
}

// RevokeSessionOf ends one open session of the principal for reason, one of the revoke reasons, and logs revoked; ErrSessionEnded when the principal has no such open session; the app authorises the caller.
func (s *Service) RevokeSessionOf(ctx context.Context, q db.Querier, principal, id uuid.UUID, reason string, m Meta) (Result, error) {
	q = s.names.Q(q)
	if err := db.RequireTx(q); err != nil {
		return Result{}, err
	}
	if !slices.Contains(revokeReasons, reason) {
		return Result{}, fmt.Errorf("authkit: %q is not a revoke reason", reason)
	}
	m = m.clean()
	now := s.now()
	revoked, err := session.RevokeOpen(ctx, q, id, principal, reason, now)
	if err != nil {
		return Result{}, err
	}
	if !revoked {
		return Result{Refusal: ErrSessionEnded}, nil
	}
	ended, err := session.Load(ctx, q, id, principal)
	if err != nil {
		return Result{}, err
	}
	return Result{}, s.record(ctx, q, now, SourceRevokeSession, events.Event{PrincipalID: &principal, SessionID: &id, ScopeID: ended.ScopeID,
		Audience: ended.Audience, Result: ResultRevoked, IP: m.IP, UserAgent: m.UserAgent})
}

// ListEvents is the principal's sign-in log, newest first, without the
// excluded results, and its count. A bare pinned connection is fine.
func (s *Service) ListEvents(ctx context.Context, q db.Querier, principal uuid.UUID, exclude []string, limit, offset int) ([]Event, int, error) {
	q = s.names.Q(q)
	for _, r := range exclude {
		if r == "" || strings.Contains(r, ",") {
			return nil, 0, fmt.Errorf("authkit: %q is not a result name", r)
		}
	}
	return events.List(ctx, q, principal, exclude, limit, offset)
}

var revokeReasons = []string{ReasonLogout, ReasonUser, ReasonPasswordChanged, ReasonPasswordReset, ReasonReuseDetected, ReasonAdmin, ReasonPasskeyRemoved, ReasonIdentityRemoved}

// RevokeAllSessions ends every open session of the principal for reason,
// one of the revoke reasons (ReasonAdmin for an admin's action), and logs
// revoked for each, then forgets every remembered device of the principal
// (Core.ForgetDevices). Any other reason is an error. Needs a transaction.
func (s *Service) RevokeAllSessions(ctx context.Context, q db.Querier, principal uuid.UUID, reason string, m Meta) (Result, error) {
	q = s.names.Q(q)
	if err := db.RequireTx(q); err != nil {
		return Result{}, err
	}
	if !slices.Contains(revokeReasons, reason) {
		return Result{}, fmt.Errorf("authkit: %q is not a revoke reason", reason)
	}
	m = m.clean()
	now := s.now()
	ended, err := session.RevokeOpenAll(ctx, q, principal, reason, now)
	if err != nil {
		return Result{}, err
	}
	for _, sess := range ended {
		if err := s.record(ctx, q, now, SourceRevokeAll, events.Event{PrincipalID: &principal, SessionID: &sess.ID, ScopeID: sess.ScopeID,
			Audience: sess.Audience, Result: ResultRevoked, IP: m.IP, UserAgent: m.UserAgent}); err != nil {
			return Result{}, err
		}
	}
	if err := s.forgetDevices(ctx, q, principal, SourceRevokeAll, m, now); err != nil {
		return Result{}, err
	}
	return Result{}, nil
}

func (s *Service) forgetDevices(ctx context.Context, q db.Querier, principal uuid.UUID, src string, m Meta, now time.Time) error {
	rows, err := q.Query(ctx, "DELETE FROM auth_devices WHERE principal_id = $1 RETURNING audience", principal)
	if err != nil {
		return err
	}
	var audiences []string
	for rows.Next() {
		var aud string
		if err := rows.Scan(&aud); err != nil {
			rows.Close()
			return err
		}
		audiences = append(audiences, aud)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	slices.Sort(audiences)
	audiences = slices.Compact(audiences)
	for _, aud := range audiences {
		if err := s.record(ctx, q, now, src, events.Event{PrincipalID: &principal, Audience: aud, Result: ResultDeviceForgotten,
			IP: m.IP, UserAgent: m.UserAgent}); err != nil {
			return err
		}
	}
	return nil
}
