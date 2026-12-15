package device_test

import (
	"errors"
	"testing"
	"time"

	"github.com/sylly-mika/authkit"
	"github.com/sylly-mika/authkit/authkittest"
	"github.com/sylly-mika/authkit/device"
	"github.com/sylly-mika/authkit/secondfactor"
)

func TestNewRefusesDeviceRules(t *testing.T) {
	svc, err := authkit.New(authkit.Config{Issuer: "test", Secret: []byte("a-test-secret-of-at-least-32-bytes!")}, authkittest.NewPrincipals())
	if err != nil {
		t.Fatal(err)
	}
	factors, err := secondfactor.New(svc, secondfactor.Rules{})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name    string
		factors *secondfactor.Module
		rules   device.Rules
		want    string
	}{
		{"negative TTL", factors, device.Rules{Audiences: map[authkit.Audience]device.AudienceRules{"staff": {TTL: -time.Second}}}, `device: Rules.Audiences["staff"].TTL is negative`},
		{"On without factors", nil, device.Rules{Audiences: map[authkit.Audience]device.AudienceRules{"staff": {On: true}}}, "device: an audience with On needs the secondfactor module"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := device.New(svc, tc.factors, tc.rules)
			if got != nil || err == nil || err.Error() != tc.want {
				t.Fatalf("New = %v, %v; want nil and %q", got, err, tc.want)
			}
		})
	}
	good, err := device.New(svc, nil, device.Rules{})
	if good == nil || err != nil {
		t.Fatalf("New after the refusals = %v, %v; want a module and nil", good, err)
	}
	again, err := device.New(svc, nil, device.Rules{})
	if again != nil || !errors.Is(err, authkit.ErrAttached) {
		t.Fatalf("second New = %v, %v; want nil and ErrAttached", again, err)
	}
}
