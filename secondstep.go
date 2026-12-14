package authkit

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/sylly-mika/authkit/db"
	"github.com/sylly-mika/authkit/internal/events"
	"github.com/sylly-mika/authkit/internal/factor"
	"github.com/sylly-mika/authkit/internal/throttle"
	"github.com/sylly-mika/authkit/internal/token"
)

var errNoDeviceGate = errors.New("authkit: Meta.TrustDevice needs the device module")

// VerifySecondStep completes a sign-in that returned Result.SecondStep, with an authenticator code, an emailed code or a recovery code. A wrong code counts on the challenge and on the login's throttle; the refusal's writes must be committed.
func (s *Service) VerifySecondStep(ctx context.Context, q db.Querier, aud Audience, token string, method FactorKind, code string, m Meta) (Result, error) {
	q = s.names.Q(q)
	if err := db.RequireTx(q); err != nil {
		return Result{}, err
	}
	if s.verifier == nil {
		return Result{Refusal: ErrSecondFactorsOff}, nil
	}
	if m.TrustDevice && s.devices == nil {
		return Result{}, errNoDeviceGate
	}
	m = m.clean()
	now := s.now()
	_, maxTries := s.verifier.ChallengeRules()
	ch, ok, err := factor.LockChallenge(ctx, q, token, string(aud), now, maxTries)
	if err != nil {
		return Result{}, err
	}
	if !ok {
		return Result{Refusal: ErrChallengeEnded}, nil
	}
	p, err := s.principals.ByID(ctx, q, ch.PrincipalID, aud)
	if errors.Is(err, ErrUnknownLogin) {
		return Result{Refusal: ErrChallengeEnded}, nil
	}
	if err != nil {
		return Result{}, err
	}
	ev := events.Event{PrincipalID: &p.ID, Audience: string(aud), Login: p.Login, IP: m.IP, UserAgent: m.UserAgent}
	until, locked, err := throttle.Locked(ctx, q, ch.ThrottleKey, string(aud), now)
	if err != nil {
		return Result{}, err
	}
	if locked {
		ev.Result = ResultLocked
		if err := s.record(ctx, q, now, SourceSecondStep, ev); err != nil {
			return Result{}, err
		}
		return Result{Refusal: ErrLocked{RetryAfter: until.Sub(now)}}, nil
	}
	newDevice := ch.Reason == string(ReasonNewDevice)
	if newDevice && method != FactorEmail {
		return s.failSecondStep(ctx, q, ch, aud, now, ev, maxTries)
	}
	if method != FactorTOTP && method != FactorEmail && method != FactorRecovery {
		return s.failSecondStep(ctx, q, ch, aud, now, ev, maxTries)
	}
	kind := method
	if newDevice {
		kind = FactorKind(ch.FirstFactor)
	}
	adm, refusal, err := s.admit(ctx, q, Proposal{Principal: p, Audience: aud, SecondFactor: kind, Source: SourceSecondStep})
	if err != nil {
		return Result{}, err
	}
	if refusal != nil {
		ev.Result = refusal.Result
		if err := s.record(ctx, q, now, SourceSecondStep, ev); err != nil {
			return Result{}, err
		}
		return Result{Refusal: refusal.Err}, nil
	}
	if newDevice {
		dv, isDV := s.verifier.(DeviceCodeVerifier)
		if !isDV {
			return Result{Refusal: ErrSecondFactorsOff}, nil
		}
		ok, err = dv.VerifyDeviceCode(ctx, q, p.ID, code)
	} else {
		ok, err = s.verifier.Verify(ctx, q, p.ID, method, code)
	}
	if err != nil {
		return Result{}, err
	}
	if !ok {
		return s.failSecondStep(ctx, q, ch, aud, now, ev, maxTries)
	}
	if err := factor.SpendChallenge(ctx, q, ch.ID, now); err != nil {
		return Result{}, err
	}
	if err := throttle.Clear(ctx, q, ch.ThrottleKey, string(aud)); err != nil {
		return Result{}, err
	}
	res, err := s.openSignedIn(ctx, q, SourceSecondStep, grant{p: p, aud: aud, adm: adm, m: m, now: now, factor: kind})
	if err != nil {
		return Result{}, err
	}
	if method == FactorRecovery {
		left, err := s.verifier.RecoveryCodesLeft(ctx, q, p.ID)
		if err != nil {
			return Result{}, err
		}
		res.RecoveryCodesLeft = &left
	}
	var trusted bool
	asked := !newDevice && ch.Origin == "login" && s.devices != nil && s.devices.Asks(aud, FactorPassword)
	if asked {
		if trusted, err = s.devices.Seen(ctx, q, p.ID, aud, m.DeviceToken, now); err != nil {
			return Result{}, err
		}
	}
	res.DeviceTrusted = trusted
	ev.SessionID, ev.ScopeID = &res.Session.ID, adm.ScopeID
	if newDevice || (asked && !trusted) {
		ev.Result = ResultDeviceConfirmed
		if err := s.record(ctx, q, now, SourceSecondStep, ev); err != nil {
			return Result{}, err
		}
	}
	if m.TrustDevice || (ch.Origin == "reset" && s.devices != nil) {
		if res.DeviceToken, res.DeviceExpiresAt, err = s.devices.Trust(ctx, q, p.ID, aud, m, now); err != nil {
			return Result{}, err
		}
		ev.Result = ResultDeviceTrusted
		if err := s.record(ctx, q, now, SourceSecondStep, ev); err != nil {
			return Result{}, err
		}
	}
	return res, nil
}

func (s *Service) failSecondStep(ctx context.Context, q db.Querier, ch factor.Challenge, aud Audience, now time.Time, ev events.Event, maxTries int) (Result, error) {
	if err := factor.FailChallenge(ctx, q, ch.ID); err != nil {
		return Result{}, err
	}
	if err := throttle.Fail(ctx, q, ch.ThrottleKey, string(aud), now, s.cfg.Throttle); err != nil {
		return Result{}, err
	}
	ev.Result = ResultBadCode
	if ch.Reason == string(ReasonNewDevice) {
		ev.Result = ResultDeviceConfirmFailed
	}
	if err := s.record(ctx, q, now, SourceSecondStep, ev); err != nil {
		return Result{}, err
	}
	if ch.Tries+1 >= maxTries {
		return Result{Refusal: ErrChallengeEnded}, nil
	}
	return Result{Refusal: ErrBadCode}, nil
}

func (s *Service) secondFactorMethods(ctx context.Context, q db.Querier, id uuid.UUID, kinds []string) ([]FactorKind, error) {
	held := make(map[string]bool, len(kinds))
	for _, k := range kinds {
		held[k] = true
	}
	var methods []FactorKind
	if held[string(FactorTOTP)] {
		methods = append(methods, FactorTOTP)
	}
	if held[string(FactorEmail)] {
		methods = append(methods, FactorEmail)
	}
	if len(kinds) > 0 {
		left, err := s.verifier.RecoveryCodesLeft(ctx, q, id)
		if err != nil {
			return nil, err
		}
		if left > 0 {
			methods = append(methods, FactorRecovery)
		}
	}
	return methods, nil
}

func (s *Service) issueSecondStep(ctx context.Context, q db.Querier, source string, p Principal, aud Audience, origin string, reason StepReason, first FactorKind, throttleKey string, methods []FactorKind, scope *uuid.UUID, m Meta, now time.Time) (Result, error) {
	ttl, _ := s.verifier.ChallengeRules()
	raw, exp, err := factor.CreateChallenge(ctx, q, s.cfg.Rand, p.ID, string(aud), origin, string(reason), string(first), throttleKey, now, ttl)
	if err != nil {
		return Result{}, err
	}
	ev := events.Event{PrincipalID: &p.ID, Audience: string(aud), ScopeID: scope, Login: p.Login, Result: ResultSecondStepRequired, IP: m.IP, UserAgent: m.UserAgent}
	if err := s.record(ctx, q, now, source, ev); err != nil {
		return Result{}, err
	}
	return Result{Principal: p, SecondStep: &SecondStep{Token: raw, ExpiresAt: exp, Methods: methods, Reason: reason}}, nil
}

// SendSecondStepEmail issues an emailed sign-in code for a live second-step challenge. The code is minted later by MintEmailCode and never returned here. Needs a transaction.
func (s *Service) SendSecondStepEmail(ctx context.Context, q db.Querier, aud Audience, raw string, m Meta) (Result, error) {
	q = s.names.Q(q)
	if err := db.RequireTx(q); err != nil {
		return Result{}, err
	}
	if s.verifier == nil {
		return Result{Refusal: ErrSecondFactorsOff}, nil
	}
	m = m.clean()
	now := s.now()
	_, maxTries := s.verifier.ChallengeRules()
	var principalID uuid.UUID
	var throttleKey, reason string
	err := q.QueryRow(ctx, `SELECT principal_id, throttle_key, reason FROM auth_second_step_challenges
		WHERE challenge_hash = $1 AND audience = $2 AND used_at IS NULL AND expires_at > $3 AND tries < $4`,
		token.Hash(raw), string(aud), now, maxTries).Scan(&principalID, &throttleKey, &reason)
	if errors.Is(err, db.ErrNoRows) {
		return Result{Refusal: ErrChallengeEnded}, nil
	}
	if err != nil {
		return Result{}, err
	}
	until, locked, err := throttle.Locked(ctx, q, throttleKey, string(aud), now)
	if err != nil {
		return Result{}, err
	}
	if locked {
		return Result{Refusal: ErrLocked{RetryAfter: until.Sub(now)}}, nil
	}
	newDevice := reason == string(ReasonNewDevice)
	if !newDevice {
		confirmed, err := factor.ConfirmedKinds(ctx, q, principalID)
		if err != nil {
			return Result{}, err
		}
		if !slices.Contains(confirmed, string(FactorEmail)) {
			return Result{Refusal: ErrFactorNotFound}, nil
		}
	}
	req, retryAfter, err := s.verifier.SendCode(ctx, q, principalID)
	if err != nil {
		return Result{}, err
	}
	if retryAfter > 0 {
		return Result{Refusal: ErrResendTooSoon{RetryAfter: retryAfter}}, nil
	}
	p, err := s.principals.ByID(ctx, q, principalID, aud)
	if err != nil {
		return Result{}, err
	}
	if newDevice {
		if err := s.record(ctx, q, now, SourceSecondStep, events.Event{PrincipalID: &p.ID, Audience: string(aud), Login: p.Login,
			Result: ResultDeviceConfirmSent, IP: m.IP, UserAgent: m.UserAgent}); err != nil {
			return Result{}, err
		}
	}
	return Result{Principal: p, EmailCode: &req}, nil
}
