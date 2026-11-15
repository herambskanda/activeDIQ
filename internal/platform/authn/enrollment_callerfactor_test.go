package authn

import (
	"context"
	"encoding/base32"
	"errors"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

const (
	cfConn = "11111111-1111-4111-8111-111111111111"
	cfUser = "22222222-2222-4222-8222-222222222222"
)

// enrolDirectory creates and activates a directory user's TOTP (notice still pending) and returns id and seed.
func (e *env) enrolDirectory(t *testing.T, tid tenant.ID, guid string) (string, []byte) {
	t.Helper()
	var (
		id   string
		seed []byte
	)
	if err := e.tx(t, tid, func(ctx context.Context, tx store.Tx) error {
		p, err := e.svc.Enroll(ctx, tx, tid, Subject{ConnectionID: cfConn, ObjectGUID: guid}, "phone")
		if err != nil {
			return err
		}
		id = p.ID
		p.Seed.Expose(func(b []byte) { seed, err = base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(string(b)) })
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.tx(t, tid, func(ctx context.Context, tx store.Tx) error {
		return e.svc.Activate(ctx, tx, tid, id, hotp(seed, stepAt(e.now)))
	}); err != nil {
		t.Fatal(err)
	}
	return id, seed
}

func (e *env) verifyCaller(t *testing.T, tid tenant.ID, guid, code string) error {
	t.Helper()
	var got error
	if err := e.tx(t, tid, func(ctx context.Context, tx store.Tx) error {
		_, got = e.svc.VerifyCaller(ctx, tx, tid, Subject{ConnectionID: cfConn, ObjectGUID: guid}, code)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return got
}

func (e *env) notice(t *testing.T, tid tenant.ID, id string, o NoticeState) error {
	t.Helper()
	var got error
	if err := e.tx(t, tid, func(ctx context.Context, tx store.Tx) error {
		got = e.svc.RecordNotice(ctx, tx, tid, id, o)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return got
}

// ENH-09 §5 / DM-37.I7, I9 (T-2144 acceptance 2): a factor cannot verify a caller until 24 h after its notice
// was ACCEPTED, however correct the code; a refusal spends no attempt and no step.
func Test_caller_factor_cooling_off_and_notice(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		id, seed := e.enrolDirectory(t, e.a, cfUser)
		code := func() string { return hotp(seed, stepAt(e.now)) }

		// Notice still pending: the clock has not started.
		if err := e.verifyCaller(t, e.a, cfUser, code()); !errors.Is(err, ErrCoolingOff) {
			t.Fatalf("pending notice: %v, want ErrCoolingOff", err)
		}
		if err := e.notice(t, e.a, id, NoticeFailed); err != nil {
			t.Fatal(err)
		}
		if err := e.verifyCaller(t, e.a, cfUser, code()); !errors.Is(err, ErrNoticeNotDelivered) {
			t.Fatalf("failed notice: %v", err)
		}
		accepted := e.now
		if err := e.notice(t, e.a, id, NoticeSent); err != nil {
			t.Fatal(err)
		}
		// Immediately after enrolment: blocked.
		if err := e.verifyCaller(t, e.a, cfUser, code()); !errors.Is(err, ErrCoolingOff) {
			t.Fatalf("just enrolled: %v", err)
		}
		// 23 h later: still blocked. 25 h later: accepted.
		e.now = accepted.Add(23 * time.Hour)
		if err := e.verifyCaller(t, e.a, cfUser, code()); !errors.Is(err, ErrCoolingOff) {
			t.Fatalf("23h: %v", err)
		}
		e.now = accepted.Add(25 * time.Hour)
		if err := e.verifyCaller(t, e.a, cfUser, code()); err != nil {
			t.Fatalf("25h: %v", err)
		}
		// Replay of the same step is refused like any other TOTP.
		if err := e.verifyCaller(t, e.a, cfUser, code()); err == nil {
			t.Fatal("replayed code verified")
		}
		// No failure was charged by the cooling-off refusals: the pause budget is untouched.
		var n int
		if err := e.tx(t, e.a, func(ctx context.Context, tx store.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM public.authn_totp_failures WHERE enrollment_id = $1::uuid AND NOT succeeded`, id).Scan(&n)
		}); err != nil || n > 1 { // the replay may charge one
			t.Fatalf("failures charged: %d %v", n, err)
		}
	})
}

// The window is a database rule, not application courtesy: the application role cannot pull it forward,
// start it without a notice, or restart a final notice.
func Test_cooling_off_cannot_be_shortened_or_forged(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		id, _ := e.enrolDirectory(t, e.a, cfUser)
		if _, err := e.exec(t, e.a, `UPDATE public.authn_authenticator_enrollments SET cooling_off_until = now() WHERE id = $1::uuid`, id); err == nil {
			t.Fatal("cooling_off_until set without a notice")
		}
		if err := e.notice(t, e.a, id, NoticeSent); err != nil {
			t.Fatal(err)
		}
		if _, err := e.exec(t, e.a, `UPDATE public.authn_authenticator_enrollments
			SET notice_accepted_at = notice_accepted_at - interval '48 hours', cooling_off_until = cooling_off_until - interval '48 hours' WHERE id = $1::uuid`, id); err == nil {
			t.Fatal("cooling-off window was moved")
		}
		if err := e.notice(t, e.a, id, NoticeSent); !errors.Is(err, ErrNoticeTransition) {
			t.Fatalf("second sent: %v", err)
		}
		if err := e.notice(t, e.a, id, NoticeAbandoned); !errors.Is(err, ErrNoticeTransition) {
			t.Fatalf("abandon after sent: %v", err)
		}
		if _, err := e.exec(t, e.a, `UPDATE public.authn_authenticator_enrollments SET notice_state = 'pending' WHERE id = $1::uuid`, id); err == nil {
			t.Fatal("notice_state went backwards")
		}
		// A console account never carries a notice state.
		cid, _ := e.enrol(t, e.a)
		if err := e.notice(t, e.a, cid, NoticeSent); !errors.Is(err, ErrNoticeTransition) {
			t.Fatalf("console enrolment took a notice: %v", err)
		}
	})
}

// Tenant isolation: another tenant's enrolment of the same user is invisible.
func Test_caller_factor_is_tenant_scoped(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		id, _ := e.enrolDirectory(t, e.a, cfUser)
		if err := e.notice(t, e.a, id, NoticeSent); err != nil {
			t.Fatal(err)
		}
		if err := e.verifyCaller(t, e.b, cfUser, "000000"); !errors.Is(err, ErrNoCallerFactor) {
			t.Fatalf("tenant B saw A's factor: %v", err)
		}
	})
}

// Security review of T-2144: the first set of the window is stamped by the database clock. A statement that
// supplies a backdated acceptance, or starts the window on a legacy row (notice_state NULL), gains nothing.
func Test_cooling_off_start_is_database_clock_and_legacy_rows_stay_closed(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		id, _ := e.enrolDirectory(t, e.a, cfUser)
		if _, err := e.exec(t, e.a, `UPDATE public.authn_authenticator_enrollments
			SET notice_state = 'sent', notice_accepted_at = now() - interval '48 hours', cooling_off_until = now() - interval '24 hours'
			WHERE id = $1::uuid`, id); err != nil {
			t.Fatalf("a forged 'sent' should be overwritten, not error: %v", err)
		}
		var ahead bool
		if err := e.tx(t, e.a, func(ctx context.Context, tx store.Tx) error {
			return tx.QueryRow(ctx, `SELECT cooling_off_until > now() + interval '23 hours' AND notice_accepted_at > now() - interval '1 minute'
				FROM public.authn_authenticator_enrollments WHERE id = $1::uuid`, id).Scan(&ahead)
		}); err != nil || !ahead {
			t.Fatalf("window not stamped from the database clock: %v %v", ahead, err)
		}
		if err := e.verifyCaller(t, e.a, cfUser, "000000"); !errors.Is(err, ErrCoolingOff) {
			t.Fatalf("backdated notice verified: %v", err)
		}

		// Legacy row: notice_state NULL (predates 0080) cannot be moved to any notice state.
		lid, _ := e.enrolDirectory(t, e.a, "55555555-5555-4555-8555-555555555555")
		if err := e.d.ExecOwner(context.Background(), `ALTER TABLE public.authn_authenticator_enrollments DISABLE TRIGGER authn_enrollments_guard;
			ALTER TABLE public.authn_authenticator_enrollments DISABLE TRIGGER authn_enrollments_insert_guard;
			SELECT set_config('app.tenant_id', '`+e.a.String()+`', false);
			UPDATE public.authn_authenticator_enrollments SET notice_state = NULL WHERE id = '`+lid+`'::uuid;
			ALTER TABLE public.authn_authenticator_enrollments ENABLE TRIGGER authn_enrollments_guard;
			ALTER TABLE public.authn_authenticator_enrollments ENABLE TRIGGER authn_enrollments_insert_guard`); err != nil {
			t.Fatal(err)
		}
		var legacy string
		if err := e.tx(t, e.a, func(ctx context.Context, tx store.Tx) error {
			return tx.QueryRow(ctx, `SELECT coalesce(notice_state, 'NULL') FROM public.authn_authenticator_enrollments WHERE id = $1::uuid`, lid).Scan(&legacy)
		}); err != nil || legacy != "NULL" {
			t.Fatalf("legacy fixture not NULL: %q %v", legacy, err)
		}
		for _, st := range []string{"sent", "failed", "abandoned"} {
			if _, err := e.exec(t, e.a, `UPDATE public.authn_authenticator_enrollments SET notice_state = $2 WHERE id = $1::uuid`, lid, st); err == nil {
				t.Fatalf("legacy row moved NULL -> %s", st)
			}
		}
		if err := e.notice(t, e.a, lid, NoticeSent); !errors.Is(err, ErrNoticeTransition) && err == nil {
			t.Fatalf("RecordNotice on legacy row: %v", err)
		}
	})
}
