package device

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/sylly-mika/authkit"
	"github.com/sylly-mika/authkit/db"
	"github.com/sylly-mika/authkit/internal/token"
	"github.com/sylly-mika/authkit/secondfactor"
)

const defaultTTL = 30 * 24 * time.Hour

// Rules configures remembered devices per audience.
type Rules struct {
	// Audiences holds each audience's rules; an audience without an entry has the zero AudienceRules.
	Audiences map[authkit.Audience]AudienceRules
}

// AudienceRules is one audience's device rules.
type AudienceRules struct {
	// On asks a sign-in from an untrusted device for an emailed code. Off, Trust, List and Forget still work.
	On bool
	// TTL is how long a device stays trusted after Trust; use does not extend it. Zero is 30 days.
	TTL time.Duration
	// PasskeyCounts lets a passkey sign-in through on a device the audience does not trust: any passkey of the person counts.
	PasskeyCounts bool
}

// Module trusts, lists and forgets a person's devices.
type Module struct {
	core *authkit.Core
	r    Rules
}

// Device is one of the caller's trusted devices.
type Device struct {
	ID                               uuid.UUID
	IP, UserAgent                    string
	CreatedAt, LastSeenAt, ExpiresAt time.Time
	// Current marks the device whose token List was given.
	Current bool
}

// ErrDeviceUnknown is Forget's refusal for a device that is not one of the caller's in the session's audience.
var ErrDeviceUnknown = errors.New("device: unknown device")

// New checks r and attaches the module as "device"; factors is required when an audience is On. New gives svc its device gate: Login, passkey sign-in and VerifySecondStep then ask it.
func New(svc *authkit.Service, factors *secondfactor.Module, r Rules) (*Module, error) {
	for aud, ar := range r.Audiences {
		if ar.TTL < 0 {
			return nil, fmt.Errorf("device: Rules.Audiences[%q].TTL is negative", aud)
		}
		if ar.On && factors == nil {
			return nil, errors.New("device: an audience with On needs the secondfactor module")
		}
	}
	core, err := svc.Attach("device")
	if err != nil {
		return nil, err
	}
	m := &Module{core: core, r: r}
	if err := m.core.SetDeviceGate(gate{m: m}); err != nil {
		return nil, err
	}
	return m, nil
}

type gate struct{ m *Module }

func (g gate) Asks(aud authkit.Audience, f authkit.FactorKind) bool {
	r := g.m.r.Audiences[aud]
	return r.On && !(f == authkit.FactorPasskey && r.PasskeyCounts)
}

func (g gate) Trusted(ctx context.Context, q db.Querier, principal uuid.UUID, aud authkit.Audience, raw string, now time.Time) (bool, error) {
	q = g.m.core.Q(q)
	var ok bool
	err := q.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM auth_devices WHERE token_hash = $1 AND principal_id = $2 AND audience = $3 AND expires_at > $4)`,
		authkit.HashToken(raw), principal, string(aud), now).Scan(&ok)
	return ok, err
}

func (g gate) Seen(ctx context.Context, q db.Querier, principal uuid.UUID, aud authkit.Audience, raw string, now time.Time) (bool, error) {
	q = g.m.core.Q(q)
	n, err := q.Exec(ctx, `UPDATE auth_devices SET last_seen_at = $4 WHERE token_hash = $1 AND principal_id = $2 AND audience = $3 AND expires_at > $4`,
		authkit.HashToken(raw), principal, string(aud), now)
	return n == 1, err
}

func (g gate) Trust(ctx context.Context, q db.Querier, principal uuid.UUID, aud authkit.Audience, meta authkit.Meta, now time.Time) (string, time.Time, error) {
	return g.m.store(ctx, g.m.core.Q(q), principal, aud, meta.Clean(), now)
}

// Trust mints a device token for the caller's session, replacing the caller's device that meta.DeviceToken names; it needs a sign-in within Config.Recent.
func (m *Module) Trust(ctx context.Context, q db.Querier, c *authkit.Claims, meta authkit.Meta) (authkit.Result, error) {
	q = m.core.Q(q)
	if err := db.RequireTx(q); err != nil {
		return authkit.Result{}, err
	}
	meta = meta.Clean()
	now := m.core.Now()
	sess, ok, err := m.core.Fresh(ctx, q, c, m.core.Config().Recent, now)
	if err != nil {
		return authkit.Result{}, err
	}
	if !ok {
		return authkit.Result{Refusal: authkit.ErrReauthRequired}, nil
	}
	raw, exp, err := m.store(ctx, q, c.Subject, authkit.Audience(c.Audience), meta, now)
	if err != nil {
		return authkit.Result{}, err
	}
	if err := m.record(ctx, q, c, sess, meta, authkit.ResultDeviceTrusted, now); err != nil {
		return authkit.Result{}, err
	}
	return authkit.Result{DeviceToken: raw, DeviceExpiresAt: exp}, nil
}

// List returns the caller's live devices in the session's audience, newest first; Current marks the one whose token is current.
func (m *Module) List(ctx context.Context, q db.Querier, c *authkit.Claims, current string) ([]Device, error) {
	q = m.core.Q(q)
	rows, err := q.Query(ctx, `SELECT id, token_hash = $3, ip, user_agent, created_at, last_seen_at, expires_at FROM auth_devices WHERE principal_id = $1 AND audience = $2 AND expires_at > $4 ORDER BY created_at DESC, id`,
		c.Subject, c.Audience, authkit.HashToken(current), m.core.Now())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Device
	for rows.Next() {
		var d Device
		if err := rows.Scan(&d.ID, &d.Current, &d.IP, &d.UserAgent, &d.CreatedAt, &d.LastSeenAt, &d.ExpiresAt); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// Forget deletes one of the caller's devices in the session's audience; ErrDeviceUnknown when there is no such device.
func (m *Module) Forget(ctx context.Context, q db.Querier, c *authkit.Claims, id uuid.UUID, meta authkit.Meta) (authkit.Result, error) {
	q = m.core.Q(q)
	if err := db.RequireTx(q); err != nil {
		return authkit.Result{}, err
	}
	meta = meta.Clean()
	now := m.core.Now()
	sess, err := m.core.LockSession(ctx, q, c, now)
	if errors.Is(err, db.ErrNoRows) {
		return authkit.Result{Refusal: authkit.ErrSessionEnded}, nil
	}
	if err != nil {
		return authkit.Result{}, err
	}
	n, err := q.Exec(ctx, `DELETE FROM auth_devices WHERE id = $1 AND principal_id = $2 AND audience = $3`, id, c.Subject, c.Audience)
	if err != nil {
		return authkit.Result{}, err
	}
	if n == 0 {
		return authkit.Result{Refusal: ErrDeviceUnknown}, nil
	}
	if err := m.record(ctx, q, c, sess, meta, authkit.ResultDeviceForgotten, now); err != nil {
		return authkit.Result{}, err
	}
	return authkit.Result{}, nil
}

// ForgetAll deletes every one of the caller's devices in the session's audience.
func (m *Module) ForgetAll(ctx context.Context, q db.Querier, c *authkit.Claims, meta authkit.Meta) (authkit.Result, error) {
	q = m.core.Q(q)
	if err := db.RequireTx(q); err != nil {
		return authkit.Result{}, err
	}
	meta = meta.Clean()
	now := m.core.Now()
	sess, err := m.core.LockSession(ctx, q, c, now)
	if errors.Is(err, db.ErrNoRows) {
		return authkit.Result{Refusal: authkit.ErrSessionEnded}, nil
	}
	if err != nil {
		return authkit.Result{}, err
	}
	n, err := q.Exec(ctx, `DELETE FROM auth_devices WHERE principal_id = $1 AND audience = $2`, c.Subject, c.Audience)
	if err != nil {
		return authkit.Result{}, err
	}
	if n > 0 {
		if err := m.record(ctx, q, c, sess, meta, authkit.ResultDeviceForgotten, now); err != nil {
			return authkit.Result{}, err
		}
	}
	return authkit.Result{}, nil
}

func (m *Module) store(ctx context.Context, q db.Querier, principal uuid.UUID, aud authkit.Audience, meta authkit.Meta, now time.Time) (raw string, exp time.Time, err error) {
	if meta.DeviceToken != "" {
		if _, err := q.Exec(ctx, `DELETE FROM auth_devices WHERE token_hash = $1 AND principal_id = $2 AND audience = $3`, authkit.HashToken(meta.DeviceToken), principal, string(aud)); err != nil {
			return "", time.Time{}, err
		}
	}
	id, err := token.ID(m.core.Rand())
	if err != nil {
		return "", time.Time{}, err
	}
	raw, hash, err := token.New(m.core.Rand())
	if err != nil {
		return "", time.Time{}, err
	}
	exp = now.Add(m.ttl(aud))
	if _, err := q.Exec(ctx, `INSERT INTO auth_devices (id, token_hash, principal_id, audience, ip, user_agent, created_at, last_seen_at, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $7, $8)`,
		id, hash, principal, string(aud), meta.IP, meta.UserAgent, now, exp); err != nil {
		return "", time.Time{}, err
	}
	return raw, exp, nil
}

func (m *Module) ttl(aud authkit.Audience) time.Duration {
	if t := m.r.Audiences[aud].TTL; t > 0 {
		return t
	}
	return defaultTTL
}

func (m *Module) record(ctx context.Context, q db.Querier, c *authkit.Claims, sess authkit.Session, meta authkit.Meta, result string, now time.Time) error {
	return m.core.Record(ctx, q, authkit.SourceDevice, authkit.Event{At: now, PrincipalID: &c.Subject, SessionID: &c.SessionID,
		ScopeID: sess.ScopeID, Audience: c.Audience, Result: result, IP: meta.IP, UserAgent: meta.UserAgent})
}
