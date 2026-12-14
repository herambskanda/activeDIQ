package authn

// E2.13 FR-31: a break-glass session lives 60 minutes at most, and activity does not extend it.

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestBreakGlassCap60m(t *testing.T) {
	each(t, func(t *testing.T, e *sessEnv) {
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
