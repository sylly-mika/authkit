package tests

import (
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/sylly-mika/authkit"
	"github.com/sylly-mika/authkit/db"
	"github.com/sylly-mika/authkit/device"
	"github.com/sylly-mika/authkit/internal/kittest"
)

func (w *world) trust(c *authkit.Claims, m authkit.Meta) authkit.Result {
	w.T.Helper()
	return w.InAuth(func(q db.Querier) (authkit.Result, error) { return w.Svc.Device.Trust(w.Ctx, q, c, m) })
}

func TestDeviceTrustStoresOnlyTheHash(t *testing.T) {
	for _, tc := range []struct {
		name string
		ttl  time.Duration
		want time.Duration
	}{{"default", 0, 30 * 24 * time.Hour}, {"set", 48 * time.Hour, 48 * time.Hour}} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, func(r *kittest.Rules) {
				r.Device = &device.Rules{Audiences: map[authkit.Audience]device.AudienceRules{"staff": {TTL: tc.ttl}}}
			})
			id := w.User("ada@example.invalid", "the right password")
			c := w.Claims(w.SignIn("ada@example.invalid", "the right password"))
			now := w.Clock.Now()
			res := w.trust(c, authkit.Meta{IP: "192.0.2.9", UserAgent: "ua-one"})
			if res.Refusal != nil || res.DeviceToken == "" || !res.DeviceExpiresAt.Equal(now.Add(tc.want)) {
				t.Fatalf("Trust = %v, token <redacted> (empty %v), expires %v; want no refusal, a token, %v", res.Refusal, res.DeviceToken == "", res.DeviceExpiresAt, now.Add(tc.want))
			}
			if n := w.Count(`SELECT count(*) FROM auth_devices WHERE principal_id = $1`, id); n != 1 {
				t.Fatalf("Ada has %d device rows, want 1", n)
			}
			var (
				hash                     []byte
				aud, ip, ua              string
				created, seen, expiresAt time.Time
			)
			if err := w.D.Row(t, `SELECT token_hash, audience, ip, user_agent, created_at, last_seen_at, expires_at FROM auth_devices WHERE principal_id = $1`, id).
				Scan(&hash, &aud, &ip, &ua, &created, &seen, &expiresAt); err != nil {
				t.Fatal(err)
			}
			if string(hash) != string(authkit.HashToken(res.DeviceToken)) {
				t.Errorf("token_hash is not the hash of the returned token <redacted>")
			}
			if aud != "staff" || ip != "192.0.2.9" || ua != "ua-one" || !created.Equal(now) || !seen.Equal(now) || !expiresAt.Equal(res.DeviceExpiresAt) {
				t.Errorf("device row = %s, %s, %s, %v, %v, %v; want staff, 192.0.2.9, ua-one, %v, %v, %v", aud, ip, ua, created, seen, expiresAt, now, now, res.DeviceExpiresAt)
			}
			if n := w.Count(`SELECT count(*) FROM auth_devices d WHERE position($1 in d::text) > 0`, res.DeviceToken); n != 0 {
				t.Errorf("%d device rows hold the raw token <redacted>", n)
			}
			if n := w.Count(`SELECT count(*) FROM auth_events e WHERE position($1 in e::text) > 0`, res.DeviceToken); n != 0 {
				t.Errorf("%d events hold the raw token <redacted>", n)
			}
			if n := w.Count(`SELECT count(*) FROM auth_events WHERE principal_id = $1 AND result = 'device_trusted'`, id); n != 1 {
				t.Errorf("%d device_trusted events, want 1", n)
			}
			if n := w.Count(`SELECT count(*) FROM auth_events WHERE principal_id = $1 AND result = 'device_trusted' AND source = 'device' AND session_id = $2`, id, c.SessionID); n != 1 {
				t.Errorf("device_trusted events from device on Ada's session = %d, want 1", n)
			}
		})
	}
}

func TestDeviceRefusalsWriteNothing(t *testing.T) {
	cases := []struct {
		name   string
		logout bool
		call   func(w *world, c *authkit.Claims, d uuid.UUID) authkit.Result
		want   error
	}{
		{"Trust after the recent window", false, func(w *world, c *authkit.Claims, _ uuid.UUID) authkit.Result {
			return w.trust(c, authkit.Meta{})
		}, authkit.ErrReauthRequired},
		{"Trust after logout", true, func(w *world, c *authkit.Claims, _ uuid.UUID) authkit.Result {
			return w.trust(c, authkit.Meta{})
		}, authkit.ErrReauthRequired},
		{"Forget after logout", true, func(w *world, c *authkit.Claims, d uuid.UUID) authkit.Result {
			return w.InAuth(func(q db.Querier) (authkit.Result, error) { return w.Svc.Device.Forget(w.Ctx, q, c, d, authkit.Meta{}) })
		}, authkit.ErrSessionEnded},
		{"ForgetAll after logout", true, func(w *world, c *authkit.Claims, _ uuid.UUID) authkit.Result {
			return w.InAuth(func(q db.Querier) (authkit.Result, error) { return w.Svc.Device.ForgetAll(w.Ctx, q, c, authkit.Meta{}) })
		}, authkit.ErrSessionEnded},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, func(r *kittest.Rules) { r.Device = &device.Rules{} })
			id := w.User("ada@example.invalid", "the right password")
			c := w.Claims(w.SignIn("ada@example.invalid", "the right password"))
			res := w.trust(c, authkit.Meta{})
			if res.Refusal != nil {
				t.Fatalf("Trust = %v", res.Refusal)
			}
			var d uuid.UUID
			if err := w.D.Row(t, `SELECT id FROM auth_devices WHERE token_hash = $1`, authkit.HashToken(res.DeviceToken)).Scan(&d); err != nil {
				t.Fatal(err)
			}
			if tc.logout {
				w.InAuth(func(q db.Querier) (authkit.Result, error) { return w.Svc.Logout(w.Ctx, q, c, authkit.Meta{}) })
			} else {
				w.Clock.Advance(6 * time.Minute)
			}
			if got := tc.call(w, c, d); !errors.Is(got.Refusal, tc.want) {
				t.Errorf("refusal = %v, want %v", got.Refusal, tc.want)
			}
			if n := w.Count(`SELECT count(*) FROM auth_devices WHERE principal_id = $1`, id); n != 1 {
				t.Errorf("Ada has %d device rows, want 1", n)
			}
			if n := w.Count(`SELECT count(*) FROM auth_devices WHERE id = $1`, d); n != 1 {
				t.Errorf("Ada's device D is gone")
			}
			if n := w.Count(`SELECT count(*) FROM auth_events WHERE principal_id = $1 AND result = 'device_trusted'`, id); n != 1 {
				t.Errorf("%d device_trusted events, want 1", n)
			}
			if n := w.Count(`SELECT count(*) FROM auth_events WHERE principal_id = $1 AND result = 'device_forgotten'`, id); n != 0 {
				t.Errorf("%d device_forgotten events, want 0", n)
			}
		})
	}
}

func TestDeviceTrustReplacesOnlyTheCallersDevice(t *testing.T) {
	w := newWorld(t, func(r *kittest.Rules) { r.Device = &device.Rules{} })
	ada := w.User("ada@example.invalid", "the right password")
	bob := w.User("bob@example.invalid", "bob's password")
	ca := w.Claims(w.SignIn("ada@example.invalid", "the right password"))
	cb := w.Claims(w.SignIn("bob@example.invalid", "bob's password"))
	t1 := w.trust(ca, authkit.Meta{}).DeviceToken
	b1 := w.trust(cb, authkit.Meta{}).DeviceToken
	t2 := w.trust(ca, authkit.Meta{DeviceToken: t1}).DeviceToken
	if t1 == "" || b1 == "" || t2 == "" {
		t.Fatal("a Trust returned no token")
	}
	if n := w.Count(`SELECT count(*) FROM auth_devices WHERE principal_id = $1`, ada); n != 1 {
		t.Errorf("after replacing T1 Ada has %d device rows, want 1", n)
	}
	if n := w.Count(`SELECT count(*) FROM auth_devices WHERE principal_id = $1 AND token_hash = $2`, ada, authkit.HashToken(t2)); n != 1 {
		t.Errorf("Ada's device row is not T2 <redacted>")
	}
	if res := w.trust(ca, authkit.Meta{DeviceToken: b1}); res.Refusal != nil {
		t.Fatalf("Trust naming Bob's token = %v", res.Refusal)
	}
	if n := w.Count(`SELECT count(*) FROM auth_devices WHERE principal_id = $1`, ada); n != 2 {
		t.Errorf("after naming Bob's token Ada has %d device rows, want 2", n)
	}
	if n := w.Count(`SELECT count(*) FROM auth_devices WHERE principal_id = $1`, bob); n != 1 {
		t.Errorf("Bob has %d device rows, want 1", n)
	}
	if n := w.Count(`SELECT count(*) FROM auth_devices WHERE principal_id = $1 AND token_hash = $2`, bob, authkit.HashToken(b1)); n != 1 {
		t.Errorf("Bob's device row is not B1 <redacted>")
	}
}

func TestDeviceListShowsTheCallersLiveDevices(t *testing.T) {
	w := newWorld(t, func(r *kittest.Rules) {
		r.Device = &device.Rules{Audiences: map[authkit.Audience]device.AudienceRules{"staff": {TTL: time.Hour}}}
	})
	w.User("ada@example.invalid", "the right password")
	w.User("bob@example.invalid", "bob's password")
	if res := w.trust(w.Claims(w.SignIn("ada@example.invalid", "the right password")), authkit.Meta{}); res.Refusal != nil {
		t.Fatalf("Trust D0 = %v", res.Refusal)
	}
	w.Clock.Advance(2 * time.Hour)
	c := w.Claims(w.SignIn("ada@example.invalid", "the right password"))
	d1At := w.Clock.Now()
	d1 := w.trust(c, authkit.Meta{IP: "192.0.2.9", UserAgent: "ua-one"}).DeviceToken
	w.Clock.Advance(time.Minute)
	d2 := w.trust(c, authkit.Meta{IP: "192.0.2.9", UserAgent: "ua-two"}).DeviceToken
	client := w.Login("client", "ada@example.invalid", "the right password")
	if client.Refusal != nil {
		t.Fatalf("client sign-in refused: %v", client.Refusal)
	}
	w.trust(w.Claims(client), authkit.Meta{})
	w.trust(w.Claims(w.SignIn("bob@example.invalid", "bob's password")), authkit.Meta{})
	idOf := func(tok string) uuid.UUID {
		t.Helper()
		var id uuid.UUID
		if err := w.D.Row(t, `SELECT id FROM auth_devices WHERE token_hash = $1`, authkit.HashToken(tok)).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	id1, id2 := idOf(d1), idOf(d2)
	list := func(current string) []device.Device {
		t.Helper()
		var got []device.Device
		if err := w.D.InAuthTx(w.Ctx, func(q db.Querier) error {
			var err error
			got, err = w.Svc.Device.List(w.Ctx, q, c, current)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return got
	}
	got := list(d1)
	if len(got) != 2 || got[0].ID != id2 || got[1].ID != id1 || got[0].Current || !got[1].Current {
		t.Fatalf("List(D1 <redacted>) = %+v; want D2 then D1, only D1 current", got)
	}
	if d := got[1]; d.IP != "192.0.2.9" || d.UserAgent != "ua-one" || !d.CreatedAt.Equal(d1At) || !d.LastSeenAt.Equal(d.CreatedAt) || !d.ExpiresAt.Equal(d.CreatedAt.Add(time.Hour)) {
		t.Errorf("D1 = %+v; want 192.0.2.9, ua-one, created %v, last seen then, expiring an hour later", d, d1At)
	}
	got = list("")
	if len(got) != 2 || got[0].ID != id2 || got[1].ID != id1 || got[0].Current || got[1].Current {
		t.Errorf(`List("") = %+v; want D2 then D1, neither current`, got)
	}
}

func TestDeviceForget(t *testing.T) {
	w := newWorld(t, func(r *kittest.Rules) { r.Device = &device.Rules{} })
	ada := w.User("ada@example.invalid", "the right password")
	w.User("bob@example.invalid", "bob's password")
	c := w.Claims(w.SignIn("ada@example.invalid", "the right password"))
	d1 := w.trust(c, authkit.Meta{}).DeviceToken
	d2 := w.trust(c, authkit.Meta{}).DeviceToken
	b1 := w.trust(w.Claims(w.SignIn("bob@example.invalid", "bob's password")), authkit.Meta{}).DeviceToken
	idOf := func(tok string) uuid.UUID {
		t.Helper()
		var id uuid.UUID
		if err := w.D.Row(t, `SELECT id FROM auth_devices WHERE token_hash = $1`, authkit.HashToken(tok)).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	id1, id2, idB := idOf(d1), idOf(d2), idOf(b1)
	forget := func(id uuid.UUID) authkit.Result {
		t.Helper()
		return w.InAuth(func(q db.Querier) (authkit.Result, error) {
			return w.Svc.Device.Forget(w.Ctx, q, c, id, authkit.Meta{})
		})
	}
	forgotten := func() int {
		t.Helper()
		return w.Count(`SELECT count(*) FROM auth_events WHERE principal_id = $1 AND result = 'device_forgotten'`, ada)
	}
	if res := forget(id1); res.Refusal != nil {
		t.Fatalf("Forget(D1) = %v", res.Refusal)
	}
	if n := w.Count(`SELECT count(*) FROM auth_devices WHERE id = $1`, id1); n != 0 {
		t.Errorf("D1 is still stored")
	}
	if n := w.Count(`SELECT count(*) FROM auth_devices WHERE id = $1`, id2); n != 1 {
		t.Errorf("D2 is gone")
	}
	if n := w.Count(`SELECT count(*) FROM auth_events WHERE principal_id = $1 AND result = 'device_forgotten' AND source = 'device' AND session_id = $2`, ada, c.SessionID); n != 1 || forgotten() != 1 {
		t.Errorf("device_forgotten events from device on Ada's session = %d of %d, want 1 of 1", n, forgotten())
	}
	for name, id := range map[string]uuid.UUID{"D1 again": id1, "Bob's B1": idB} {
		if res := forget(id); !errors.Is(res.Refusal, device.ErrDeviceUnknown) {
			t.Errorf("Forget(%s) = %v, want device.ErrDeviceUnknown", name, res.Refusal)
		}
	}
	if n := w.Count(`SELECT count(*) FROM auth_devices WHERE id = $1`, idB); n != 1 {
		t.Errorf("Bob's B1 is gone")
	}
	if n := forgotten(); n != 1 {
		t.Errorf("%d device_forgotten events, want 1", n)
	}
}

func TestDeviceForgetAll(t *testing.T) {
	w := newWorld(t, func(r *kittest.Rules) { r.Device = &device.Rules{} })
	ada := w.User("ada@example.invalid", "the right password")
	c := w.Claims(w.SignIn("ada@example.invalid", "the right password"))
	w.trust(c, authkit.Meta{})
	w.trust(c, authkit.Meta{})
	client := w.Login("client", "ada@example.invalid", "the right password")
	if client.Refusal != nil {
		t.Fatalf("client sign-in refused: %v", client.Refusal)
	}
	c1 := w.trust(w.Claims(client), authkit.Meta{}).DeviceToken
	forgetAll := func() authkit.Result {
		t.Helper()
		return w.InAuth(func(q db.Querier) (authkit.Result, error) { return w.Svc.Device.ForgetAll(w.Ctx, q, c, authkit.Meta{}) })
	}
	if res := forgetAll(); res.Refusal != nil {
		t.Fatalf("ForgetAll = %v", res.Refusal)
	}
	if n := w.Count(`SELECT count(*) FROM auth_devices WHERE principal_id = $1 AND audience = 'staff'`, ada); n != 0 {
		t.Errorf("%d staff devices left, want 0", n)
	}
	if n := w.Count(`SELECT count(*) FROM auth_devices WHERE principal_id = $1 AND token_hash = $2`, ada, authkit.HashToken(c1)); n != 1 {
		t.Errorf("the client device C1 <redacted> is gone")
	}
	if n := w.Count(`SELECT count(*) FROM auth_events WHERE principal_id = $1 AND result = 'device_forgotten' AND audience = 'staff'`, ada); n != 1 {
		t.Errorf("%d staff device_forgotten events, want 1", n)
	}
	if res := forgetAll(); res.Refusal != nil {
		t.Fatalf("second ForgetAll = %v", res.Refusal)
	}
	if n := w.Count(`SELECT count(*) FROM auth_events WHERE principal_id = $1 AND result = 'device_forgotten'`, ada); n != 1 {
		t.Errorf("after a second ForgetAll %d device_forgotten events, want 1", n)
	}
}

func TestDevicePruneDropsExpiredDevices(t *testing.T) {
	w := newWorld(t, func(r *kittest.Rules) {
		r.Device = &device.Rules{Audiences: map[authkit.Audience]device.AudienceRules{"staff": {TTL: time.Hour}}}
	})
	w.User("ada@example.invalid", "the right password")
	old := w.trust(w.Claims(w.SignIn("ada@example.invalid", "the right password")), authkit.Meta{}).DeviceToken
	w.Clock.Advance(50 * time.Minute)
	young := w.trust(w.Claims(w.SignIn("ada@example.invalid", "the right password")), authkit.Meta{}).DeviceToken
	if old == "" || young == "" {
		t.Fatal("a Trust returned no token")
	}
	w.Clock.Advance(20 * time.Minute)
	w.prune()
	if n := w.Count(`SELECT count(*) FROM auth_devices WHERE token_hash = $1`, authkit.HashToken(old)); n != 0 {
		t.Errorf("the expired device Old <redacted> is still stored")
	}
	if n := w.Count(`SELECT count(*) FROM auth_devices WHERE token_hash = $1`, authkit.HashToken(young)); n != 1 {
		t.Errorf("the live device New <redacted> is gone")
	}
}
