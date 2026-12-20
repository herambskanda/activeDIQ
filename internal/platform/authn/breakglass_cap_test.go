package authn

// E2.13 FR-31: once an SSO provider is enabled, a break-glass session lives 60 minutes at most, and activity
// does not extend it.

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// switchPolicy is a PolicySource whose answer a test changes, as enabling an SSO provider does.
type switchPolicy struct{ p Policy }

func (s *switchPolicy) SessionPolicy(context.Context, tenant.ID) (Policy, error) { return s.p, nil }

func TestBreakGlassCapOnlyWithSSOProvider(t *testing.T) {
	enabled := Policy{Absolute: 8 * time.Hour}
	none := Policy{Absolute: 8 * time.Hour, NoSSOProvider: true}
	for name, c := range map[string]struct {
		p       Policy
		methods []string
		want    time.Duration
	}{
		"provider enabled, password": {enabled, []string{"password", "totp"}, BreakGlassSessionCap},
		"provider enabled, sso":      {enabled, []string{"sso", "totp"}, 8 * time.Hour},
		"no provider, password":      {none, []string{"password", "totp"}, 8 * time.Hour},
		"default policy, password":   {DefaultPolicy, []string{"password"}, DefaultPolicy.Absolute},
	} {
		if got := c.p.absoluteFor(c.methods); got != c.want {
			t.Errorf("%s: absolute lifetime = %s, want %s", name, got, c.want)
		}
	}
}

// Enabling SSO caps the password sessions that are already open: no long session survives the switch.
func TestEnablingSSOCapsOpenPasswordSessions(t *testing.T) {
	each(t, func(t *testing.T, e *sessEnv) {
		ctx := context.Background()
		e.skewClock(t)
		src := &switchPolicy{Policy{Idle: 4 * time.Hour, Absolute: 8 * time.Hour, MaxConcurrent: 5, Eviction: EvictOldestCreated, NoSSOProvider: true}}
		s := e.node(t, src.p)
		s.policies = src
		acct := e.account(t)
		mk := func(methods ...string) CreateResult {
			r, err := s.Create(ctx, CreateInput{Tenant: e.ten, Account: acct, Methods: methods, Epoch: epochOf(t, s, e.ten, acct)})
			if err != nil {
				t.Fatalf("Create: %v", err)
			}
			return r
		}
		old, sso := mk("password", "totp"), mk("sso", "totp")
		e.clk.advance(2 * time.Hour)
		young := mk("password", "totp")
		if _, err := s.Lookup(ctx, old.Token); err != nil {
			t.Fatalf("a two-hour password session with no provider: %v", err)
		}

		db, err := store.Open(ctx, store.Config{DSN: e.d.AppDSN()})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(db.Close)
		src.p.NoSSOProvider = false
		var ended int
		if err := db.WithTenant(ctx, e.ten, func(ctx context.Context, tx store.Tx) (err error) {
			ended, err = s.CapPasswordSessionsTx(ctx, tx, e.ten, accountChain(acct))
			return err
		}); err != nil {
			t.Fatalf("CapPasswordSessionsTx: %v", err)
		}
		if ended != 1 {
			t.Fatalf("ended %d sessions, want the one old password session", ended)
		}
		// The end is stored, so it holds even if the provider is switched off again.
		src.p.NoSSOProvider = true
		if _, err := s.Lookup(ctx, old.Token); !errors.Is(err, ErrExpired) {
			t.Fatalf("the old password session = %v, want ErrExpired", err)
		}
		src.p.NoSSOProvider = false
		for name, tok := range map[string]Token{"young password": young.Token, "sso": sso.Token} {
			if _, err := s.Lookup(ctx, tok); err != nil {
				t.Fatalf("the %s session at the switch: %v", name, err)
			}
		}
		e.clk.advance(BreakGlassSessionCap)
		if _, err := s.Lookup(ctx, young.Token); !errors.Is(err, ErrExpired) {
			t.Fatalf("the young password session at 60 minutes = %v, want ErrExpired", err)
		}
		if _, err := s.Lookup(ctx, sso.Token); err != nil {
			t.Fatalf("the sso session: %v", err)
		}
	})
}

func TestBreakGlassCap60m(t *testing.T) {
	each(t, func(t *testing.T, e *sessEnv) {
		e.skewClock(t) // the fake clock runs an hour ahead of the database clock
		long := Policy{Idle: 30 * time.Minute, Absolute: 8 * time.Hour, MaxConcurrent: 3, Eviction: EvictOldestCreated}
		s := e.node(t, long)
		acct := e.account(t)
		mk := func(methods ...string) CreateResult {
			r, err := s.Create(context.Background(), CreateInput{Tenant: e.ten, Account: acct, Methods: methods, Epoch: epochOf(t, s, e.ten, acct)})
			if err != nil {
				t.Fatalf("Create: %v", err)
			}
			return r
		}
		bg, sso := mk("password", "totp"), mk("sso", "totp")
		if got := bg.Session.AbsoluteExpiry.Sub(bg.Session.CreatedAt); got != BreakGlassSessionCap {
			t.Fatalf("break-glass absolute lifetime = %s, want %s", got, BreakGlassSessionCap)
		}
		if got := sso.Session.AbsoluteExpiry.Sub(sso.Session.CreatedAt); got != long.Absolute {
			t.Fatalf("sso absolute lifetime = %s, want the policy's %s", got, long.Absolute)
		}
		e.clk.advance(25 * time.Minute)
		if _, err := s.Lookup(context.Background(), sso.Token); err != nil { // busy, inside the 30 m idle limit
			t.Fatalf("the sso session at 25 minutes: %v", err)
		}
		rotated, err := s.Rotate(context.Background(), bg.Token, ReasonRoleChanged)
		if err != nil {
			t.Fatalf("Rotate: %v", err)
		}
		if !rotated.Session.AbsoluteExpiry.Equal(bg.Session.AbsoluteExpiry) {
			t.Fatalf("rotation moved the deadline from %s to %s", bg.Session.AbsoluteExpiry, rotated.Session.AbsoluteExpiry)
		}
		for _, step := range []time.Duration{20 * time.Minute, 14 * time.Minute} { // busy up to minute 59
			e.clk.advance(step)
			for _, tok := range []Token{rotated.Token, sso.Token} {
				if _, err := s.Lookup(context.Background(), tok); err != nil {
					t.Fatalf("lookup inside the hour: %v", err)
				}
			}
		}
		e.clk.advance(time.Minute)
		if _, err := s.Lookup(context.Background(), rotated.Token); !errors.Is(err, ErrExpired) {
			t.Fatalf("break-glass lookup at 60 minutes = %v, want ErrExpired", err)
		}
		if _, err := s.Lookup(context.Background(), sso.Token); err != nil {
			t.Fatalf("the sso session at 60 minutes: %v", err)
		}
	})
}
