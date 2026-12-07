package ad

// M1-F3: a Session says when its connection is gone, so an owner can open a new one, and an Open error
// says when the DC refused the credential, so the owner does not bind again and again.

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/secret"
)

func waitDead(t *testing.T, s *Session) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !s.Dead() {
		if time.Now().After(deadline) {
			t.Fatal("Dead() stayed false")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestSessionDeadAfterCancelledCall(t *testing.T) {
	up := startFakeUpstream(t, 0)
	s := replSession(t, up)
	if s.Dead() {
		t.Fatal("a freshly opened session is dead")
	}
	up.silent.Store(true)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := s.RootDSE(ctx); done <- err }()
	if err := <-done; err == nil {
		t.Fatal("a call that was never answered succeeded")
	}
	waitDead(t, s)
}

// A request holds s.mu for its whole round trip; the owner must still be able to ask.
func TestSessionDeadDoesNotWaitForARequestInFlight(t *testing.T) {
	s := replSession(t, startFakeUpstream(t, 0))
	s.mu.Lock()
	defer s.mu.Unlock()
	done := make(chan bool, 1)
	go func() { done <- s.Dead() }()
	select {
	case dead := <-done:
		if dead {
			t.Fatal("a live session is dead")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Dead() waited for the session lock")
	}
}

func TestSessionDeadAfterServerClosesTheIdleConnection(t *testing.T) {
	up := startFakeUpstream(t, 0)
	s := replSession(t, up)
	up.closeConns() // a DC restart or an idle disconnect, with no request in flight
	waitDead(t, s)
}

func TestSessionDeadAfterClose(t *testing.T) {
	s := replSession(t, startFakeUpstream(t, 0))
	if err := s.Close(); err != nil {
		t.Logf("close: %v", err)
	}
	waitDead(t, s)
}

func TestCredentialRefused(t *testing.T) {
	open := func(addr string, up *fakeUpstream) error {
		t.Helper()
		p, pool := startFaultProxy(t, up.dial, injectPlan{skip: 1 << 30})
		if addr == "" {
			addr = p.Addr()
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		s, err := Open(ctx, Config{Servers: []string{addr}, RootCAs: pool, Timeout: 2 * time.Second,
			Credential: Credential{BindName: "svc@lab.test", Password: secret.FromBytes([]byte("pw"))}})
		if err == nil {
			s.Close()
			t.Fatal("open succeeded")
		}
		return err
	}
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	unreachable := closed.Addr().String()
	closed.Close()

	refused := startFakeUpstream(t, 0)
	refused.bindCode = 49
	busy := startFakeUpstream(t, 0)
	busy.bindCode = 52 // unavailable: a DC that is still starting
	stalled := startFakeUpstream(t, 0)
	stalled.silent.Store(true)

	for name, c := range map[string]struct {
		err  error
		want bool
	}{
		"invalid credentials":   {open("", refused), true},
		"DC not ready":          {open("", busy), false},
		"bind never answered":   {open("", stalled), false},
		"nothing listening":     {open(unreachable, startFakeUpstream(t, 0)), false},
		"a code of its own":     {NewError(CodeBindFailed), false},
		"not a directory error": {errors.New("invalid credentials"), false},
		"nil":                   {nil, false},
	} {
		if got := CredentialRefused(c.err); got != c.want {
			t.Errorf("%s: CredentialRefused(%v) = %v, want %v", name, c.err, got, c.want)
		}
	}
}
