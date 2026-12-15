package tests

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/sylly-mika/authkit"
	"github.com/sylly-mika/authkit/authkittest"
	"github.com/sylly-mika/authkit/db"
	"github.com/sylly-mika/authkit/device"
	"github.com/sylly-mika/authkit/internal/kittest"
)

const devAda = "ada@example.invalid"

func deviceOn(aud authkit.Audience, r device.AudienceRules) func(*kittest.Rules) {
	return func(c *kittest.Rules) {
		c.Device = &device.Rules{Audiences: map[authkit.Audience]device.AudienceRules{aud: r}}
	}
}

func (w *world) loginFrom(aud authkit.Audience, login, raw string) authkit.Result {
	w.T.Helper()
	return w.InAuth(func(q db.Querier) (authkit.Result, error) {
		return w.Svc.Password.Login(w.Ctx, q, aud, login, pw, authkit.Meta{IP: "192.0.2.1", UserAgent: "authkit-test", DeviceToken: raw})
	})
}

func (w *world) verifyFrom(aud authkit.Audience, tok string, method authkit.FactorKind, code, raw string, trust bool) authkit.Result {
	w.T.Helper()
	return w.InAuth(func(q db.Querier) (authkit.Result, error) {
		return w.Svc.VerifySecondStep(w.Ctx, q, aud, tok, method, code, authkit.Meta{IP: "192.0.2.1", UserAgent: "authkit-test", DeviceToken: raw, TrustDevice: trust})
	})
}

func (w *world) seedDevice(principal uuid.UUID, aud authkit.Audience, raw string, exp time.Time) uuid.UUID {
	w.T.Helper()
	id := uuid.New()
	w.D.Exec(w.T, `INSERT INTO auth_devices (id, token_hash, principal_id, audience, created_at, last_seen_at, expires_at) VALUES ($1, $2, $3, $4, $5, $5, $6)`,
		id, authkit.HashToken(raw), principal, string(aud), w.Clock.Now(), exp)
	return id
}

func (w *world) newDeviceCode(aud authkit.Audience, tok string) string {
	w.T.Helper()
	sent := w.stepSend(aud, tok)
	if sent.Refusal != nil || sent.EmailCode == nil {
		w.T.Fatalf("send the device code: %v", sent.Refusal)
	}
	mail, err := w.mint(sent.EmailCode.ID)
	if err != nil {
		w.T.Fatalf("mint: %v", err)
	}
	return mail.Code
}

func (w *world) stepRow(tok string) (origin, reason, first string) {
	w.T.Helper()
	if err := w.D.Row(w.T, `SELECT origin, reason, first_factor FROM auth_second_step_challenges WHERE challenge_hash = $1`, authkit.HashToken(tok)).Scan(&origin, &reason, &first); err != nil {
		w.T.Fatal(err)
	}
	return origin, reason, first
}

func (w *world) deviceTimes(raw string) (seen, exp time.Time) {
	w.T.Helper()
	if err := w.D.Row(w.T, `SELECT last_seen_at, expires_at FROM auth_devices WHERE token_hash = $1`, authkit.HashToken(raw)).Scan(&seen, &exp); err != nil {
		w.T.Fatal(err)
	}
	return seen, exp
}

func (w *world) devicesOf(id uuid.UUID, aud authkit.Audience, raw string) (all, match int) {
	w.T.Helper()
	all = w.Count(`SELECT count(*) FROM auth_devices WHERE principal_id = $1`, id)
	match = w.Count(`SELECT count(*) FROM auth_devices WHERE principal_id = $1 AND audience = $2 AND token_hash = $3`, id, string(aud), authkit.HashToken(raw))
	return all, match
}

func newDeviceStep(t *testing.T, res authkit.Result) string {
	t.Helper()
	if res.Refusal != nil || res.Session != nil || res.Tokens != nil || res.SecondStep == nil {
		t.Fatalf("refusal %v, session %v, tokens %v, second step %v; want a second step only", res.Refusal, res.Session != nil, res.Tokens != nil, res.SecondStep != nil)
	}
	if res.SecondStep.Reason != authkit.ReasonNewDevice || !slices.Equal(res.SecondStep.Methods, []authkit.FactorKind{authkit.FactorEmail}) {
		t.Fatalf("second step reason %q methods %v, want new_device [email]", res.SecondStep.Reason, res.SecondStep.Methods)
	}
	return res.SecondStep.Token
}

func TestNewDeviceLoginAsksForAnEmailedCode(t *testing.T) {
	w := newWorld(t, factors, deviceOn("client", device.AudienceRules{On: true}))
	ada := w.User(devAda, pw)
	bob := w.User("bob@example.invalid", pw)
	now := w.Clock.Now()
	w.seedDevice(ada, "client", "ada-old", now.Add(-time.Second))
	w.seedDevice(ada, "staff", "ada-staff", now.Add(time.Hour))
	w.seedDevice(bob, "client", "bob-client", now.Add(time.Hour))
	w.Clock.Advance(time.Minute)
	for _, tc := range []struct{ name, raw string }{{"no token", ""}, {"unknown", "no-such-device"}, {"expired", "ada-old"}, {"another audience's", "ada-staff"}, {"another person's", "bob-client"}} {
		t.Run(tc.name, func(t *testing.T) {
			tok := newDeviceStep(t, w.loginFrom("client", devAda, tc.raw))
			if origin, reason, first := w.stepRow(tok); origin != "login" || reason != "new_device" || first != "" {
				t.Fatalf("challenge row = %q %q %q, want login new_device ''", origin, reason, first)
			}
		})
	}
	if n := w.sessionCount(ada); n != 0 {
		t.Errorf("sessions = %d, want 0", n)
	}
	if n := w.challenges(ada); n != 5 {
		t.Errorf("challenges = %d, want 5", n)
	}
	if n := countOf(w.eventResults(ada, authkit.SourceLogin), authkit.ResultSecondStepRequired); n != 5 {
		t.Errorf("second_step_required events = %d, want 5", n)
	}
	if n := w.Count(`SELECT count(*) FROM auth_devices WHERE last_seen_at <> created_at`); n != 0 {
		t.Errorf("devices seen = %d, want 0", n)
	}
}

func TestTrustedDeviceLoginOpensASession(t *testing.T) {
	w := newWorld(t, factors, deviceOn("client", device.AudienceRules{On: true}))
	ada := w.User(devAda, pw)
	t0 := w.Clock.Now()
	w.seedDevice(ada, "client", "ada-device", t0.Add(48*time.Hour))
	w.Clock.Advance(time.Hour)
	res := w.loginFrom("client", devAda, "ada-device")
	if res.Refusal != nil || res.Session == nil || res.Tokens == nil || res.SecondStep != nil || !res.DeviceTrusted {
		t.Fatalf("refusal %v, session %v, tokens %v, second step %v, trusted %v; want a trusted session", res.Refusal, res.Session != nil, res.Tokens != nil, res.SecondStep != nil, res.DeviceTrusted)
	}
	if f := w.sessionFactor(res.Session.ID); f != "" {
		t.Errorf("session factor = %q, want ''", f)
	}
	if n := w.challenges(ada); n != 0 {
		t.Errorf("challenges = %d, want 0", n)
	}
	if n := countOf(w.eventResults(ada, authkit.SourceLogin), authkit.ResultSignedIn); n != 1 {
		t.Errorf("signed_in events = %d, want 1", n)
	}
	if seen, exp := w.deviceTimes("ada-device"); !seen.Equal(w.Clock.Now()) || !exp.Equal(t0.Add(48*time.Hour)) {
		t.Errorf("device seen %v expires %v, want %v and %v", seen, exp, w.Clock.Now(), t0.Add(48*time.Hour))
	}
	if res := w.SignIn(devAda, pw); res.DeviceTrusted {
		t.Errorf("staff sign-in DeviceTrusted = true, want false")
	}
}

func TestNewDeviceCodeOpensTheSession(t *testing.T) {
	w := newWorld(t, factors, deviceOn("client", device.AudienceRules{On: true, TTL: 48 * time.Hour}))
	for _, tc := range []struct {
		login string
		trust bool
	}{{"ada1@example.invalid", true}, {"ada2@example.invalid", false}} {
		t.Run(map[bool]string{true: "trust", false: "no trust"}[tc.trust], func(t *testing.T) {
			id := w.User(tc.login, pw)
			tok := newDeviceStep(t, w.loginFrom("client", tc.login, ""))
			code := w.newDeviceCode("client", tok)
			if n := countOf(w.eventResults(id, authkit.SourceSecondStep), authkit.ResultDeviceConfirmSent); n != 1 {
				t.Fatalf("device_confirm_sent events = %d, want 1", n)
			}
			res := w.verifyFrom("client", tok, authkit.FactorEmail, code, "", tc.trust)
			if res.Refusal != nil || res.Session == nil || res.DeviceTrusted {
				t.Fatalf("verify <redacted>: refusal %v, session %v, trusted %v", res.Refusal, res.Session != nil, res.DeviceTrusted)
			}
			if f := w.sessionFactor(res.Session.ID); f != "" {
				t.Errorf("session factor = %q, want ''", f)
			}
			evs := w.eventResults(id, authkit.SourceSecondStep)
			trusted := map[bool]int{true: 1, false: 0}[tc.trust]
			if countOf(evs, authkit.ResultDeviceConfirmed) != 1 || countOf(evs, authkit.ResultSignedIn) != 1 || countOf(evs, authkit.ResultDeviceTrusted) != trusted {
				t.Errorf("second_step events = %v, want device_confirmed, signed_in and %d device_trusted", evs, trusted)
			}
			if !tc.trust {
				if res.DeviceToken != "" {
					t.Errorf("DeviceToken = <redacted>, want none")
				}
				if all, _ := w.devicesOf(id, "client", ""); all != 0 {
					t.Errorf("devices = %d, want 0", all)
				}
				newDeviceStep(t, w.loginFrom("client", tc.login, ""))
				return
			}
			if res.DeviceToken == "" || !res.DeviceExpiresAt.Equal(w.Clock.Now().Add(48*time.Hour)) {
				t.Fatalf("DeviceToken set %v, expires %v; want a token expiring in 48h", res.DeviceToken != "", res.DeviceExpiresAt)
			}
			if all, match := w.devicesOf(id, "client", res.DeviceToken); all != 1 || match != 1 {
				t.Errorf("devices = %d, matching = %d, want 1 and 1", all, match)
			}
			for _, q := range []string{`SELECT count(*) FROM auth_devices d WHERE position($1 in d::text) > 0`, `SELECT count(*) FROM auth_events e WHERE position($1 in e::text) > 0`} {
				if n := w.Count(q, res.DeviceToken); n != 0 {
					t.Errorf("%s with <redacted> = %d, want 0", q, n)
				}
			}
			if again := w.loginFrom("client", tc.login, res.DeviceToken); again.Session == nil || !again.DeviceTrusted {
				t.Errorf("login from the trusted device: refusal %v, session %v, trusted %v", again.Refusal, again.Session != nil, again.DeviceTrusted)
			}
		})
	}
}

func TestNewDeviceCodeRefusals(t *testing.T) {
	short := func(c *kittest.Rules) { c.Factors.EmailCodeTTL = 2 * time.Minute }
	w := newWorld(t, factors, short, deviceOn("client", device.AudienceRules{On: true}))
	for i, name := range []string{"wrong code", "another method", "ended code", "resend too soon"} {
		t.Run(name, func(t *testing.T) {
			login := []string{"ada1@example.invalid", "ada2@example.invalid", "ada3@example.invalid", "ada4@example.invalid"}[i]
			id := w.User(login, pw)
			tok := newDeviceStep(t, w.loginFrom("client", login, ""))
			code := w.newDeviceCode("client", tok)
			var res authkit.Result
			switch name {
			case "wrong code":
				res = w.verifyFrom("client", tok, authkit.FactorEmail, wrong(code), "", false)
				if n := w.challengeTries(tok); n != 1 {
					t.Errorf("challenge tries = %d, want 1", n)
				}
				if n := w.Count(`SELECT failures FROM auth_throttle WHERE login = $1 AND audience = 'client'`, login); n != 1 {
					t.Errorf("throttle failures = %d, want 1", n)
				}
			case "another method":
				res = w.verifyFrom("client", tok, authkit.FactorTOTP, code, "", false)
				if n := w.codeRow(id).Tries; n != 0 {
					t.Errorf("code tries = %d, want 0", n)
				}
			case "ended code":
				w.Clock.Advance(3 * time.Minute)
				res = w.verifyFrom("client", tok, authkit.FactorEmail, code, "", false)
			case "resend too soon":
				again := w.stepSend("client", tok)
				var tooSoon authkit.ErrResendTooSoon
				if !errors.As(again.Refusal, &tooSoon) {
					t.Fatalf("resend = %v, want ErrResendTooSoon", again.Refusal)
				}
				if n := countOf(w.eventResults(id, authkit.SourceSecondStep), authkit.ResultDeviceConfirmSent); n != 1 {
					t.Errorf("device_confirm_sent events = %d, want 1", n)
				}
				return
			}
			if !errors.Is(res.Refusal, authkit.ErrBadCode) || res.Session != nil {
				t.Fatalf("verify <redacted> = %v, session %v; want ErrBadCode and no session", res.Refusal, res.Session != nil)
			}
			evs := w.eventResults(id, authkit.SourceSecondStep)
			if countOf(evs, authkit.ResultDeviceConfirmFailed) != 1 || countOf(evs, authkit.ResultBadCode) != 0 {
				t.Errorf("second_step events = %v, want one device_confirm_failed and no bad_code", evs)
			}
			if n := w.sessionCount(id); n != 0 {
				t.Errorf("sessions = %d, want 0", n)
			}
		})
	}
}

func TestAFactorHolderIsNeverAskedForAnEmailedCode(t *testing.T) {
	w := newWorld(t, factors, deviceOn("client", device.AudienceRules{On: true}))
	id, _, _ := w.enrolTOTP(devAda)
	res := w.loginFrom("client", devAda, "")
	if res.SecondStep == nil || res.SecondStep.Reason != authkit.ReasonSecondFactor || !slices.Equal(res.SecondStep.Methods, []authkit.FactorKind{authkit.FactorTOTP, authkit.FactorRecovery}) {
		t.Fatalf("refusal %v, second step %v; want second_factor [totp recovery]", res.Refusal, res.SecondStep != nil)
	}
	tok := res.SecondStep.Token
	if _, reason, _ := w.stepRow(tok); reason != "second_factor" {
		t.Errorf("challenge reason = %q, want second_factor", reason)
	}
	if sent := w.stepSend("client", tok); !errors.Is(sent.Refusal, authkit.ErrFactorNotFound) {
		t.Errorf("send = %v, want ErrFactorNotFound", sent.Refusal)
	}
	before := w.sessionCount(id)
	if got := w.verifyFrom("client", tok, authkit.FactorEmail, "000000", "", false); !errors.Is(got.Refusal, authkit.ErrBadCode) || got.Session != nil {
		t.Errorf("verify by email = %v, session %v; want ErrBadCode", got.Refusal, got.Session != nil)
	}
	if n := w.sessionCount(id); n != before {
		t.Errorf("sessions = %d, want %d", n, before)
	}
}

func TestPassingTheSecondFactorConfirmsTheDevice(t *testing.T) {
	w := newWorld(t, factors, deviceOn("client", device.AudienceRules{On: true}))
	id, secret, _ := w.enrolTOTP(devAda)
	step := w.loginFrom("client", devAda, "")
	if step.SecondStep == nil {
		t.Fatalf("login gave no second step: %v", step.Refusal)
	}
	res := w.verifyFrom("client", step.SecondStep.Token, authkit.FactorTOTP, w.code(secret), "", true)
	if res.Session == nil || res.DeviceToken == "" || res.DeviceTrusted {
		t.Fatalf("refusal %v, session %v, token set %v, trusted %v", res.Refusal, res.Session != nil, res.DeviceToken != "", res.DeviceTrusted)
	}
	if f := w.sessionFactor(res.Session.ID); f != "totp" {
		t.Errorf("session factor = %q, want totp", f)
	}
	evs := w.eventResults(id, authkit.SourceSecondStep)
	if countOf(evs, authkit.ResultDeviceConfirmed) != 1 || countOf(evs, authkit.ResultDeviceTrusted) != 1 {
		t.Errorf("second_step events = %v, want one device_confirmed and one device_trusted", evs)
	}
	w.Clock.Advance(30 * time.Second)
	again := w.loginFrom("client", devAda, res.DeviceToken)
	if again.SecondStep == nil || again.SecondStep.Reason != authkit.ReasonSecondFactor {
		t.Fatalf("login from the trusted device: refusal %v, second step %v; want a second_factor step", again.Refusal, again.SecondStep != nil)
	}
	got := w.verifyFrom("client", again.SecondStep.Token, authkit.FactorTOTP, w.code(secret), res.DeviceToken, false)
	if got.Session == nil || !got.DeviceTrusted {
		t.Fatalf("verify from the trusted device: refusal %v, session %v, trusted %v", got.Refusal, got.Session != nil, got.DeviceTrusted)
	}
	if n := countOf(w.eventResults(id, authkit.SourceSecondStep), authkit.ResultDeviceConfirmed); n != 1 {
		t.Errorf("device_confirmed events = %d, want 1", n)
	}
	if seen, _ := w.deviceTimes(res.DeviceToken); !seen.Equal(w.Clock.Now()) {
		t.Errorf("device seen %v, want %v", seen, w.Clock.Now())
	}
}

func TestPassingTheSecondFactorConfirmsOnlyALiveDeviceOfThePerson(t *testing.T) {
	const raw = "seeded-device"
	for _, tc := range []struct {
		name string
		seed func(w *world, ada uuid.UUID)
	}{
		{"another person's device", func(w *world, _ uuid.UUID) {
			w.seedDevice(w.User("bob@example.invalid", pw), "client", raw, w.Clock.Now().Add(time.Hour))
		}},
		{"a device in another audience", func(w *world, ada uuid.UUID) {
			w.seedDevice(ada, "staff", raw, w.Clock.Now().Add(time.Hour))
		}},
		{"an expired device", func(w *world, ada uuid.UUID) {
			w.seedDevice(ada, "client", raw, w.Clock.Now().Add(-time.Minute))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, factors, deviceOn("client", device.AudienceRules{On: true}))
			id, secret, _ := w.enrolTOTP(devAda)
			tc.seed(w, id)
			before, _ := w.deviceTimes(raw)
			step := w.loginFrom("client", devAda, raw)
			if step.SecondStep == nil || step.SecondStep.Reason != authkit.ReasonSecondFactor {
				t.Fatalf("login: refusal %v, second step %v; want a second_factor step", step.Refusal, step.SecondStep != nil)
			}
			w.Clock.Advance(30 * time.Second)
			got := w.verifyFrom("client", step.SecondStep.Token, authkit.FactorTOTP, w.code(secret), raw, false)
			if got.Session == nil || got.DeviceTrusted {
				t.Errorf("verify: refusal %v, session %v, trusted %v; want a session and no trusted device", got.Refusal, got.Session != nil, got.DeviceTrusted)
			}
			if seen, _ := w.deviceTimes(raw); !seen.Equal(before) {
				t.Errorf("the seeded device was seen at %v, want %v", seen, before)
			}
		})
	}
}

func TestPasskeyCounts(t *testing.T) {
	for _, tc := range []struct {
		name   string
		counts bool
	}{{"counts", true}, {"does not count", false}} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, factors, kittest.Passkeys, deviceOn("client", device.AudienceRules{On: true, PasskeyCounts: tc.counts}))
			id := w.User(devAda, pw)
			a := authkittest.NewAuthenticator("localhost", kittest.ClientOrigin)
			w.SeedPasskey(id, a)
			res := w.passkeySignIn("client", a)
			if !tc.counts {
				tok := newDeviceStep(t, res)
				if _, _, first := w.stepRow(tok); first != "passkey" {
					t.Errorf("challenge first_factor = %q, want passkey", first)
				}
				return
			}
			if res.Session == nil || res.SecondStep != nil || res.DeviceTrusted {
				t.Fatalf("refusal %v, session %v, second step %v, trusted %v; want an untrusted session", res.Refusal, res.Session != nil, res.SecondStep != nil, res.DeviceTrusted)
			}
			if n := w.challenges(id); n != 0 {
				t.Errorf("challenges = %d, want 0", n)
			}
		})
	}
}

func TestNewDeviceKeepsThePasskeyFactor(t *testing.T) {
	w := newWorld(t, factors, kittest.Passkeys, deviceOn("client", device.AudienceRules{On: true}))
	id := w.User(devAda, pw)
	a := authkittest.NewAuthenticator("localhost", kittest.ClientOrigin)
	w.SeedPasskey(id, a)
	tok := newDeviceStep(t, w.passkeySignIn("client", a))
	res := w.verifyFrom("client", tok, authkit.FactorEmail, w.newDeviceCode("client", tok), "", false)
	if res.Session == nil {
		t.Fatalf("verify <redacted>: refusal %v, no session", res.Refusal)
	}
	if f := w.sessionFactor(res.Session.ID); f != "passkey" {
		t.Errorf("session factor = %q, want passkey", f)
	}
	if n := w.Count(`SELECT count(*) FROM auth_events WHERE principal_id = $1 AND source = 'second_step' AND result = 'signed_in' AND second_factor = 'passkey'`, id); n != 1 {
		t.Errorf("signed_in events with passkey = %d, want 1", n)
	}
}

func TestDeviceGateAsksOnlyPasswordAndPasskeySignIns(t *testing.T) {
	w := newWorld(t, factors, deviceOn("staff", device.AudienceRules{On: true}))
	c := w.gateCore()
	ada := w.User(devAda, pw)
	for _, tc := range []struct {
		src  string
		aud  authkit.Audience
		f    authkit.FactorKind
		step bool
	}{
		{authkit.SourceLogin, "staff", authkit.FactorPassword, true},
		{authkit.SourcePasskeyLogin, "staff", authkit.FactorPasskey, true},
		{authkit.SourceOIDC, "staff", authkit.FactorOIDC, false},
		{authkit.SourceInvite, "staff", authkit.FactorPassword, false},
		{authkit.SourceRegister, "staff", authkit.FactorPassword, false},
		{authkit.SourceLogin, "client", authkit.FactorPassword, false},
	} {
		t.Run(tc.src+" "+string(tc.aud), func(t *testing.T) {
			res := w.InAuth(func(q db.Querier) (authkit.Result, error) {
				p, err := c.Principals().ByID(w.Ctx, q, ada, tc.aud)
				if err != nil {
					return authkit.Result{}, err
				}
				a := c.BeginVerified(tc.src, tc.aud, authkit.Meta{IP: "192.0.2.1", UserAgent: "authkit-test"})
				return c.SignIn(w.Ctx, q, a, p, tc.f)
			})
			if tc.step {
				newDeviceStep(t, res)
				return
			}
			if res.Refusal != nil || res.Session == nil || res.SecondStep != nil {
				t.Fatalf("refusal %v, session %v, second step %v; want a session", res.Refusal, res.Session != nil, res.SecondStep != nil)
			}
		})
	}
}

func TestNewDeviceFailsClosedWithoutSecondFactors(t *testing.T) {
	w := newWorld(t, deviceOn("client", device.AudienceRules{On: true}))
	ada := w.User(devAda, pw)
	res := w.loginFrom("client", devAda, "")
	if !errors.Is(res.Refusal, authkit.ErrSecondFactorsOff) || res.Session != nil {
		t.Fatalf("login = %v, session %v; want ErrSecondFactorsOff", res.Refusal, res.Session != nil)
	}
	if n := w.challenges(ada); n != 0 {
		t.Errorf("challenges = %d, want 0", n)
	}
	if n := countOf(w.eventResults(ada, authkit.SourceLogin), authkit.ResultSecondStepRequired); n != 0 {
		t.Errorf("second_step_required events = %d, want 0", n)
	}
}

func TestTrustDeviceNeedsTheDeviceModule(t *testing.T) {
	w := newWorld(t, factors)
	w.emailUser()
	tok := w.challenge(devAda)
	err := w.D.InAuthTx(w.Ctx, func(q db.Querier) error {
		_, err := w.Svc.VerifySecondStep(w.Ctx, q, "staff", tok, authkit.FactorEmail, "000000", authkit.Meta{TrustDevice: true})
		return err
	})
	if err == nil || err.Error() != "authkit: Meta.TrustDevice needs the device module" {
		t.Fatalf("VerifySecondStep with TrustDevice = %v, want the device module error", err)
	}
}

func TestATrustedLoginTakesItsDeviceRowAfterItsSession(t *testing.T) {
	w := newWorld(t, factors, deviceOn("client", device.AudienceRules{On: true}))
	ada := w.User(devAda, pw)
	dev := w.seedDevice(ada, "client", "ada-device", w.Clock.Now().Add(48*time.Hour))
	holder, err := w.D.App.BeginTx(w.Ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Rollback()
	if _, err := holder.ExecContext(w.Ctx, w.D.SQL(`SELECT 1 FROM users WHERE id = $1 FOR UPDATE`), ada); err != nil {
		t.Fatal(err)
	}
	type outcome struct {
		res authkit.Result
		err error
	}
	out := make(chan outcome, 1)
	go func() {
		var res authkit.Result
		err := w.D.InAuthTx(w.Ctx, func(q db.Querier) error {
			var err error
			res, err = w.Svc.Password.Login(w.Ctx, q, "client", devAda, pw, authkit.Meta{IP: "192.0.2.1", UserAgent: "authkit-test", DeviceToken: "ada-device"})
			return err
		})
		out <- outcome{res, err}
	}()
	w.D.WaitForLockWaiters(t, 1)
	if _, err := holder.ExecContext(w.Ctx, `SET LOCAL lock_timeout = '5s'`); err != nil {
		t.Fatal(err)
	}
	r, err := holder.ExecContext(w.Ctx, w.D.SQL(`DELETE FROM auth_devices WHERE id = $1`), dev)
	if err != nil {
		t.Fatalf("delete the device while the login waits: %v", err)
	}
	if n, err := r.RowsAffected(); err != nil || n != 1 {
		t.Fatalf("deleted %d devices (%v), want 1", n, err)
	}
	if err := holder.Commit(); err != nil {
		t.Fatal(err)
	}
	got := <-out
	if got.err != nil || got.res.Session == nil || !got.res.DeviceTrusted {
		t.Fatalf("login = %v, refusal %v, session %v, trusted %v; want a trusted session", got.err, got.res.Refusal, got.res.Session != nil, got.res.DeviceTrusted)
	}
	if n := w.sessionCount(ada); n != 1 {
		t.Errorf("sessions = %d, want 1", n)
	}
	if n := w.Count(`SELECT count(*) FROM auth_devices WHERE principal_id = $1`, ada); n != 0 {
		t.Errorf("devices = %d, want 0", n)
	}
}

func TestResetSignInTrustsItsDevice(t *testing.T) {
	dev := func(r *kittest.Rules) { r.Device = &device.Rules{} }
	reset := func(w *world, login string) authkit.Result {
		raw := w.mintLink(*w.requestReset(login).TokenID)
		return w.InAuth(func(q db.Querier) (authkit.Result, error) {
			return w.Svc.Password.CompleteReset(w.Ctx, q, "staff", raw, "the new password", authkit.Meta{})
		})
	}
	check := func(t *testing.T, w *world, id uuid.UUID, raw, source string) {
		t.Helper()
		if all, match := w.devicesOf(id, "staff", raw); all != 1 || match != 1 {
			t.Errorf("devices = %d, matching = %d, want 1 and 1", all, match)
		}
		if n := countOf(w.eventResults(id, source), authkit.ResultDeviceTrusted); n != 1 {
			t.Errorf("device_trusted events of %s = %d, want 1", source, n)
		}
		if n := w.Count(`SELECT count(*) FROM auth_events WHERE principal_id = $1 AND result = 'device_confirmed'`, id); n != 0 {
			t.Errorf("device_confirmed events = %d, want 0", n)
		}
	}
	t.Run("session reset", func(t *testing.T) {
		w := sessionWorld(t, factors, dev)
		id := w.User("ada1@example.invalid", pw)
		res := reset(w, "ada1@example.invalid")
		if res.Refusal != nil || res.Session == nil || res.DeviceToken == "" || !res.DeviceExpiresAt.Equal(w.Clock.Now().Add(30*24*time.Hour)) {
			t.Fatalf("reset: refusal %v, session %v, token set %v, expires %v", res.Refusal, res.Session != nil, res.DeviceToken != "", res.DeviceExpiresAt)
		}
		check(t, w, id, res.DeviceToken, authkit.SourceCompleteReset)
	})
	t.Run("reset with a second step", func(t *testing.T) {
		w := newWorld(t, factors, dev)
		id, secret, _ := w.enrolTOTP("ada2@example.invalid")
		res := reset(w, "ada2@example.invalid")
		if res.SecondStep == nil || res.SecondStep.Reason != authkit.ReasonSecondFactor || res.DeviceToken != "" {
			t.Fatalf("reset: refusal %v, second step %v, token set %v; want a second_factor step and no token", res.Refusal, res.SecondStep != nil, res.DeviceToken != "")
		}
		w.Clock.Advance(30 * time.Second)
		got := w.verifyFrom("staff", res.SecondStep.Token, authkit.FactorTOTP, w.code(secret), "", false)
		if got.Session == nil || got.DeviceToken == "" {
			t.Fatalf("verify: refusal %v, session %v, token set %v", got.Refusal, got.Session != nil, got.DeviceToken != "")
		}
		check(t, w, id, got.DeviceToken, authkit.SourceSecondStep)
	})
}
