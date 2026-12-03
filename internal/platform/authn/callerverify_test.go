package authn

import (
	"context"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

func (e *enrolEnv) callerCheck(t *testing.T, code string) (matched, usable bool) {
	t.Helper()
	c := CallerTOTP{Factors: e.svc, Now: func() time.Time { return e.now }}
	if err := e.tx(t, e.a, func(ctx context.Context, tx store.Tx) error {
		var err error
		matched, usable, err = c.Check(ctx, tx, e.a, enrolConn, enrolGUID, code)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return
}

func (e *enrolEnv) failures(t *testing.T) int {
	t.Helper()
	var n int
	if err := e.tx(t, e.a, func(ctx context.Context, tx store.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM public.authn_totp_failures`).Scan(&n)
	}); err != nil {
		t.Fatal(err)
	}
	return n
}

// AC-ENR-11 and AC-1: refused at 23 h after notice acceptance with the code not evaluated; accepted at 25 h.
func Test_caller_totp_cooling_off(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setupEnrol(t, s, 50)
		seed := e.enrolFirst(t)
		e.now = e.now.Add(23 * time.Hour)
		if m, u := e.callerCheck(t, hotp(seed, stepAt(e.now))); m || u {
			t.Fatalf("23 h: matched=%v usable=%v; want refused", m, u)
		}
		// Not evaluated: the step is unspent, so the same code works once the gate opens.
		e.now = e.now.Add(2 * time.Hour)
		if m, u := e.callerCheck(t, hotp(seed, stepAt(e.now))); !m || !u {
			t.Fatalf("25 h: matched=%v usable=%v; want verified", m, u)
		}
		// A wrong code on a usable factor is usable but not matched.
		e.now = e.now.Add(time.Minute)
		if m, u := e.callerCheck(t, "000000"); m || !u {
			t.Fatalf("wrong code: matched=%v usable=%v", m, u)
		}
	})
}

// AC-ENR-10 and AC-2: a notice that was never accepted (failed, then abandoned) never opens the gate, however old.
func Test_caller_totp_notice_not_sent(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setupEnrol(t, s, 50)
		e.sender.fail = true
		seed := e.enrolFirst(t)
		for _, step := range []time.Duration{time.Hour, 48 * time.Hour} {
			e.now = e.now.Add(step)
			if _, err := e.se.RetryNotices(context.Background(), e.a, 10); err != nil {
				t.Fatal(err)
			}
			if m, u := e.callerCheck(t, hotp(seed, stepAt(e.now))); m || u {
				t.Fatalf("+%v: matched=%v usable=%v; want refused", step, m, u)
			}
		}
		if n := e.failures(t); n != 0 {
			t.Fatalf("%d attempts charged for a code that was never evaluated", n)
		}
	})
}
