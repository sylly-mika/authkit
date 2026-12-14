package authkit

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"

	"github.com/sylly-mika/authkit/db"
	"github.com/sylly-mika/authkit/internal/events"
	"github.com/sylly-mika/authkit/internal/factor"
	"github.com/sylly-mika/authkit/internal/throttle"
	"github.com/sylly-mika/authkit/session"
)

// FactorPassword is the first factor of a password sign-in or reset; sessions, events and proposals store it as "".
const FactorPassword FactorKind = "password"

// SecondStepVerifier checks second-step codes for the core; the secondfactor module supplies it.
type SecondStepVerifier interface {
	Verify(ctx context.Context, q db.Querier, principal uuid.UUID, method FactorKind, code string) (ok bool, err error)
	RecoveryCodesLeft(ctx context.Context, q db.Querier, principal uuid.UUID) (int, error)
	SendCode(ctx context.Context, q db.Querier, principal uuid.UUID) (req EmailCodeRequest, retryAfter time.Duration, err error)
	ChallengeRules() (ttl time.Duration, maxTries int)
}

// SetVerifier gives the core its second-step verifier, once, before the Service serves requests.
func (c *Core) SetVerifier(v SecondStepVerifier) error {
	s := c.s
	s.mu.Lock()
	defer s.mu.Unlock()
	if v == nil {
		return errors.New("authkit: SetVerifier needs a verifier")
	}
	if s.verifier != nil {
		return ErrAttached
	}
	s.verifier = v
	return nil
}

// DeviceGate is the core's view of remembered devices; the device module supplies it.
type DeviceGate interface {
	// Asks reports whether a sign-in under aud whose first factor is f must come from a trusted device.
	Asks(aud Audience, f FactorKind) bool
	// Trusted reports whether raw names a live device of principal under aud; it locks nothing.
	Trusted(ctx context.Context, q db.Querier, principal uuid.UUID, aud Audience, raw string, now time.Time) (bool, error)
	// Seen reports whether raw names a live device of principal under aud and, when it does, sets its last-seen time to now.
	Seen(ctx context.Context, q db.Querier, principal uuid.UUID, aud Audience, raw string, now time.Time) (bool, error)
	// Trust stores a new device of principal under aud, replacing the one m.DeviceToken names, and returns its token once.
	Trust(ctx context.Context, q db.Querier, principal uuid.UUID, aud Audience, m Meta, now time.Time) (raw string, exp time.Time, err error)
}

// DeviceCodeVerifier checks the emailed code of a new-device step, for a principal that may hold no email factor; the secondfactor module's verifier implements it.
type DeviceCodeVerifier interface {
	VerifyDeviceCode(ctx context.Context, q db.Querier, principal uuid.UUID, code string) (ok bool, err error)
}

// SetDeviceGate gives the core its device gate, once, before the Service serves requests.
func (c *Core) SetDeviceGate(g DeviceGate) error {
	s := c.s
	s.mu.Lock()
	defer s.mu.Unlock()
	if g == nil {
		return errors.New("authkit: SetDeviceGate needs a gate")
	}
	if s.devices != nil {
		return ErrAttached
	}
	s.devices = g
	return nil
}

// WHY: invite, registration, reset and OIDC sign-ins prove a mailbox or an outside account; only password and passkey sign-ins ask.
func (s *Service) asksDevice(src string, aud Audience, f FactorKind) bool {
	return s.devices != nil && (src == SourceLogin || src == SourcePasskeyLogin) && s.devices.Asks(aud, f)
}

func sessionFactor(f FactorKind) FactorKind {
	if f == FactorPassword {
		return ""
	}
	return f
}

func (s *Service) core() *Core {
	return &Core{s: s}
}

func (s *Service) gateMethods(ctx context.Context, q db.Querier, id uuid.UUID, f FactorKind, skip bool) ([]FactorKind, bool, error) {
	if f == FactorPasskey || (f == FactorOIDC && skip) {
		return nil, false, nil
	}
	kinds, err := factor.ConfirmedKinds(ctx, q, id)
	if err != nil {
		return nil, false, err
	}
	// WHY: the verifier is checked before secondFactorMethods, which calls it.
	if len(kinds) > 0 && s.verifier == nil {
		return nil, true, nil
	}
	methods, err := s.secondFactorMethods(ctx, q, id, kinds)
	return methods, false, err
}

// WHY: an Admit refusal leaves the throttle counter as it is; only a sign-in clears it.
func (c *Core) SignIn(ctx context.Context, q db.Querier, a *Attempt, p Principal, f FactorKind) (Result, error) {
	q = c.Q(q)
	s := c.s
	ev := a.ev
	ev.PrincipalID = &p.ID
	if ev.Login == "" {
		ev.Login = p.Login
	}
	if a.src == SourceCompleteReset {
		return c.signInReset(ctx, q, a, p, ev)
	}
	adm, refusal, err := s.admit(ctx, q, Proposal{Principal: p, Audience: a.aud, SecondFactor: sessionFactor(f), Source: a.src})
	if err != nil {
		return Result{}, err
	}
	if refusal != nil {
		ev.Result = refusal.Result
		if err := s.record(ctx, q, a.now, a.src, ev); err != nil {
			return Result{}, err
		}
		return Result{Refusal: refusal.Err}, nil
	}
	methods, off, err := s.gateMethods(ctx, q, p.ID, f, a.skip)
	if err != nil {
		return Result{}, err
	}
	if off {
		return Result{Refusal: ErrSecondFactorsOff}, nil
	}
	var trusted, newDevice bool
	if len(methods) == 0 && s.asksDevice(a.src, a.aud, f) {
		if trusted, err = s.devices.Trusted(ctx, q, p.ID, a.aud, a.m.DeviceToken, a.now); err != nil {
			return Result{}, err
		}
		if !trusted {
			if _, ok := s.verifier.(DeviceCodeVerifier); !ok {
				return Result{Refusal: ErrSecondFactorsOff}, nil
			}
			newDevice = true
		}
	}
	if a.commit != nil {
		if err := a.commit(ctx, q); err != nil {
			return Result{}, err
		}
	}
	if len(methods) > 0 || newDevice {
		key := a.key
		if !a.keyed {
			key = Normalize(p.Login)
		}
		reason, first := ReasonSecondFactor, FactorKind("")
		if newDevice {
			methods, reason, first = []FactorKind{FactorEmail}, ReasonNewDevice, sessionFactor(f)
		}
		return s.issueSecondStep(ctx, q, a.src, p, a.aud, "login", reason, first, s.throttleKey(key), methods, adm.ScopeID, a.m, a.now)
	}
	res, err := s.openSession(ctx, q, p, a.aud, adm, a.m, a.now, sessionFactor(f))
	if err != nil {
		return Result{}, err
	}
	if trusted {
		if _, err := s.devices.Seen(ctx, q, p.ID, a.aud, a.m.DeviceToken, a.now); err != nil {
			return Result{}, err
		}
	}
	res.DeviceTrusted = trusted
	if a.counted {
		if err := throttle.Clear(ctx, q, s.throttleKey(a.key), string(a.aud)); err != nil {
			return Result{}, err
		}
	}
	ev.Result, ev.SessionID, ev.ScopeID, ev.SecondFactor = ResultSignedIn, &res.Session.ID, adm.ScopeID, string(sessionFactor(f))
	if err := s.record(ctx, q, a.now, a.src, ev); err != nil {
		return Result{}, err
	}
	return res, nil
}

func (c *Core) signInReset(ctx context.Context, q db.Querier, a *Attempt, p Principal, ev events.Event) (Result, error) {
	s := c.s
	methods, off, err := s.gateMethods(ctx, q, p.ID, FactorPassword, false)
	if err != nil {
		return Result{}, err
	}
	if off {
		return Result{Refusal: ErrSecondFactorsOff}, nil
	}
	var adm Admission
	if s.cfg.Transport == TransportSession || len(methods) > 0 {
		var refusal *Refusal
		if adm, refusal, err = s.admit(ctx, q, Proposal{Principal: p, Audience: a.aud, Source: SourceCompleteReset}); err != nil {
			return Result{}, err
		}
		if refusal != nil {
			ev.Result = refusal.Result
			if err := s.record(ctx, q, a.now, SourceCompleteReset, ev); err != nil {
				return Result{}, err
			}
			return Result{Refusal: refusal.Err}, nil
		}
	}
	if a.commit != nil {
		if err := a.commit(ctx, q); err != nil {
			return Result{}, err
		}
	}
	if len(methods) > 0 {
		return s.issueSecondStep(ctx, q, SourceCompleteReset, p, a.aud, "reset", ReasonSecondFactor, "", s.throttleKey(Normalize(p.Login)), methods, adm.ScopeID, a.m, a.now)
	}
	if s.cfg.Transport != TransportSession {
		return Result{Principal: p}, nil
	}
	res, err := s.openSignedIn(ctx, q, SourceCompleteReset, grant{p: p, aud: a.aud, adm: adm, m: a.m, now: a.now})
	if err != nil || s.devices == nil || res.Session == nil {
		return res, err
	}
	if res.DeviceToken, res.DeviceExpiresAt, err = s.devices.Trust(ctx, q, p.ID, a.aud, a.m, a.now); err != nil {
		return Result{}, err
	}
	if err := s.record(ctx, q, a.now, SourceCompleteReset, events.Event{PrincipalID: &p.ID, SessionID: &res.Session.ID, ScopeID: adm.ScopeID,
		Audience: string(a.aud), Login: p.Login, Result: ResultDeviceTrusted, IP: a.m.IP, UserAgent: a.m.UserAgent}); err != nil {
		return Result{}, err
	}
	return res, nil
}

// WHY: Admit runs before any write, so a refusal leaves the credential and the sessions as they were.
func (c *Core) Reopen(ctx context.Context, q db.Querier, sess uuid.UUID, p Principal, src string, m Meta, now time.Time, commit func(ctx context.Context, q db.Querier) error) (Result, error) {
	q = c.Q(q)
	s := c.s
	open, err := session.LockOpen(ctx, q, sess, p.ID, now)
	if errors.Is(err, db.ErrNoRows) {
		return Result{Refusal: ErrSessionEnded}, nil
	}
	if err != nil {
		return Result{}, err
	}
	g := grant{p: p, aud: Audience(open.Audience), m: m, now: now, factor: FactorKind(open.SecondFactor)}
	adm, refusal, err := s.admit(ctx, q, Proposal{Principal: p, Audience: g.aud, ScopeID: open.ScopeID, SecondFactor: g.factor, Source: src})
	if err != nil {
		return Result{}, err
	}
	if refusal != nil {
		return Result{Refusal: refusal.Err}, nil
	}
	g.adm = adm
	if err := commit(ctx, q); err != nil {
		return Result{}, err
	}
	return s.openSignedIn(ctx, q, src, g)
}
