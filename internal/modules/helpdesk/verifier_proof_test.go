package helpdesk

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant/tenanttest"
)

// F-M2b-3 (M2b-FIX0): a code-factor caller verification becomes verified only through helpdesk_cv_verify, the
// runtime role cannot read code_mac, and the window is set only at the transition.

const (
	guid3 = "66666666-6666-4666-8666-666666666666"
	guid4 = "77777777-7777-4777-8777-777777777777"
)

// pgCode is the SQLSTATE of a database error, or "".
func pgCode(err error) string {
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		return pe.Code
	}
	return ""
}

// asApp runs one statement as the runtime role in the env's tenant.
func (e *env) asApp(sql string, args ...any) error {
	return e.db.WithTenant(context.Background(), e.ten, func(ctx context.Context, tx store.Tx) error {
		_, err := tx.Exec(ctx, sql, args...)
		return err
	})
}

// callVerify calls the function as the runtime role and returns its outcome and attempts.
func (e *env) callVerify(t *testing.T, id, technician string, mac []byte) (string, *int, error) {
	t.Helper()
	var (
		outcome  string
		attempts *int
	)
	err := e.db.WithTenant(context.Background(), e.ten, func(ctx context.Context, tx store.Tx) error {
		return tx.QueryRow(ctx, `SELECT outcome, attempts FROM public.helpdesk_cv_verify($1::uuid, $2, $3)`, id, technician, mac).Scan(&outcome, &attempts)
	})
	return outcome, attempts, err
}

func (e *env) rowState(t *testing.T, id string) (state string, attempts int, verifiedAt, until, failedAt *time.Time) {
	t.Helper()
	if err := e.db.WithTenant(context.Background(), e.ten, func(ctx context.Context, tx store.Tx) error {
		return tx.QueryRow(ctx, `SELECT state, attempts, verified_at, authorised_until, failed_at FROM public.helpdesk_caller_verifications
WHERE tenant_id = $1::uuid AND id = $2::uuid`, e.ten.String(), id).Scan(&state, &attempts, &verifiedAt, &until, &failedAt)
	}); err != nil {
		t.Fatal(err)
	}
	return
}

func (e *env) macFor(id, code string) []byte {
	key, _ := fakeKey{}.Key(context.Background(), e.ten)
	return codeMAC(key, id, code)
}

// dbNow reads the database clock as the owner would see it.
func (e *env) dbClock(t *testing.T) time.Time {
	t.Helper()
	var now time.Time
	if err := e.db.WithTenant(context.Background(), e.ten, func(ctx context.Context, tx store.Tx) error {
		return tx.QueryRow(ctx, `SELECT pg_catalog.clock_timestamp()`).Scan(&now)
	}); err != nil {
		t.Fatal(err)
	}
	return now
}

func within(a, b time.Time, d time.Duration) bool { return a.Sub(b) < d && b.Sub(a) < d }

// seedTOTP inserts a totp challenge close to expiry (the only way to get an expired TOTP row).
func (e *env) seedTOTP(t *testing.T, guid string, remaining time.Duration) string {
	t.Helper()
	id, err := newUUID()
	if err != nil {
		t.Fatal(err)
	}
	if err := e.db.WithTenant(context.Background(), e.ten, func(ctx context.Context, tx store.Tx) error {
		var now time.Time
		if err := tx.QueryRow(ctx, `SELECT pg_catalog.clock_timestamp()`).Scan(&now); err != nil {
			return err
		}
		created := now.Add(-(Lifetime - remaining))
		_, err := tx.Exec(ctx, `INSERT INTO public.helpdesk_caller_verifications
  (tenant_id, id, technician_id, connection_id, object_guid, factor, destination_masked, trigger, created_at, expires_at)
VALUES ($1::uuid, $2::uuid, $3, $4::uuid, $5::uuid, 'totp', 'authenticator app', 'sheet_open', $6, $7)`,
			e.ten.String(), id, tech, conn, guid, created, created.Add(Lifetime))
		return err
	}); err != nil {
		t.Fatalf("seed totp: %v", err)
	}
	return id
}

func (e *env) issueTOTPFor(t *testing.T, guid string) Challenge {
	t.Helper()
	c, err := e.v.Issue(context.Background(), IssueInput{Tenant: e.ten, Technician: tech, Target: Target{conn, guid}, Factor: FactorTOTP})
	if err != nil {
		t.Fatalf("issue totp: %v", err)
	}
	return c
}

// directVerify is the UPDATE a compromised or buggy runtime role would run.
const directVerify = `UPDATE public.helpdesk_caller_verifications SET state = 'verified', attempts = $2,
  verified_at = pg_catalog.statement_timestamp(), authorised_until = pg_catalog.statement_timestamp() + interval '5 minutes'
WHERE tenant_id = $3::uuid AND id = $1::uuid`

// N1. Fails on main: the guard let the runtime role set issued -> verified on a code factor with no proof.
func Test_app_role_cannot_verify_without_proof(t *testing.T) {
	each(t, nil, func(t *testing.T, e *env) {
		c, err := e.issue(t, tech, user, false)
		if err != nil {
			t.Fatal(err)
		}
		err = e.asApp(`UPDATE public.helpdesk_caller_verifications SET state = 'verified',
  verified_at = pg_catalog.clock_timestamp(), authorised_until = pg_catalog.clock_timestamp() + interval '5 minutes'
WHERE tenant_id = $1::uuid AND id = $2::uuid`, e.ten.String(), c.ID)
		if pgCode(err) != "AD403" {
			t.Fatalf("the runtime role verified a challenge with no proof: %v", err)
		}
		if st, _, _, _, _ := e.rowState(t, c.ID); st != "issued" {
			t.Fatalf("state = %s", st)
		}
	})
}

// N2. Even with every same-row proof column filled in correctly, the runtime role is refused: only the
// function's owner passes the guard for a code factor.
func Test_otp_direct_update_with_full_b_proof_refused(t *testing.T) {
	each(t, nil, func(t *testing.T, e *env) {
		c, err := e.issue(t, tech, user, false)
		if err != nil {
			t.Fatal(err)
		}
		err = e.asApp(directVerify, c.ID, 1, e.ten.String())
		if pgCode(err) != "AD403" {
			t.Fatalf("full B proof accepted for a code factor: %v", err)
		}
		if st, n, _, _, _ := e.rowState(t, c.ID); st != "issued" || n != 0 {
			t.Fatalf("state=%s attempts=%d", st, n)
		}
	})
}

// N3. Fails on main: code_mac was readable. Every whole-row form fails for the runtime role; the owner can read it.
func Test_app_role_cannot_read_code_mac(t *testing.T) {
	each(t, nil, func(t *testing.T, e *env) {
		c, err := e.issue(t, tech, user, false)
		if err != nil {
			t.Fatal(err)
		}
		for _, q := range []string{
			`SELECT code_mac FROM public.helpdesk_caller_verifications WHERE id = $1::uuid`,
			`SELECT * FROM public.helpdesk_caller_verifications WHERE id = $1::uuid`,
			`SELECT t::text FROM public.helpdesk_caller_verifications t WHERE id = $1::uuid`,
			`UPDATE public.helpdesk_caller_verifications SET attempts = attempts WHERE id = $1::uuid RETURNING *`,
		} {
			err := e.db.WithTenant(context.Background(), e.ten, func(ctx context.Context, tx store.Tx) error {
				rows, err := tx.Query(ctx, q, c.ID)
				if err != nil {
					return err
				}
				defer rows.Close()
				for rows.Next() {
				}
				return rows.Err()
			})
			if pgCode(err) != "42501" {
				t.Errorf("%q: want 42501, got %v", q, err)
			}
		}
		oc, err := e.d.OwnerForTenant(context.Background(), e.ten.String())
		if err != nil {
			t.Fatal(err)
		}
		defer oc.Close(context.Background())
		var b []byte
		if err := oc.QueryRow(context.Background(), `SELECT code_mac FROM public.helpdesk_caller_verifications WHERE id = $1::uuid`, c.ID).Scan(&b); err != nil || len(b) != 32 {
			t.Fatalf("the owner cannot read code_mac: %v", err)
		}
	})
}

// N4. The function refuses a TOTP row, with or without a MAC: the database never verifies a TOTP.
func Test_verify_function_refuses_totp_row(t *testing.T) {
	each(t, nil, func(t *testing.T, e *env) {
		e.v.TOTP = &fakeTOTP{usable: true, code: "123456"}
		c := e.issueTOTPFor(t, user)
		for _, mac := range [][]byte{nil, make([]byte, 32)} {
			out, _, err := e.callVerify(t, c.ID, tech, mac)
			if err != nil || out != "refused" {
				t.Fatalf("totp row: outcome %q err %v", out, err)
			}
		}
		if st, n, _, _, _ := e.rowState(t, c.ID); st != "issued" || n != 0 {
			t.Fatalf("state=%s attempts=%d", st, n)
		}
	})
}

// N5a.
func Test_verify_function_wrong_technician_refused(t *testing.T) {
	each(t, nil, func(t *testing.T, e *env) {
		c, _ := e.issue(t, tech, user, false)
		out, _, err := e.callVerify(t, c.ID, tech2, e.macFor(c.ID, e.send.last()))
		if err != nil || out != "refused" {
			t.Fatalf("outcome %q err %v", out, err)
		}
		if st, n, _, _, _ := e.rowState(t, c.ID); st != "issued" || n != 0 {
			t.Fatalf("a wrong technician charged: state=%s attempts=%d", st, n)
		}
	})
}

// N5b.
func Test_verify_function_wrong_code_charges_attempt_and_stays_issued(t *testing.T) {
	each(t, nil, func(t *testing.T, e *env) {
		c, _ := e.issue(t, tech, user, false)
		out, n, err := e.callVerify(t, c.ID, tech, e.macFor(c.ID, wrong(e.send.last())))
		if err != nil || out != "wrong" || n == nil || *n != 1 {
			t.Fatalf("outcome %q attempts %v err %v", out, n, err)
		}
		if st, a, _, _, _ := e.rowState(t, c.ID); st != "issued" || a != 1 {
			t.Fatalf("state=%s attempts=%d", st, a)
		}
	})
}

// N5c.
func Test_verify_function_third_wrong_fails(t *testing.T) {
	each(t, nil, func(t *testing.T, e *env) {
		c, _ := e.issue(t, tech, user, false)
		bad := e.macFor(c.ID, wrong(e.send.last()))
		var out string
		for i := 0; i < 3; i++ {
			var err error
			if out, _, err = e.callVerify(t, c.ID, tech, bad); err != nil {
				t.Fatal(err)
			}
		}
		st, a, _, _, failedAt := e.rowState(t, c.ID)
		if out != "failed" || st != "failed" || a != 3 || failedAt == nil {
			t.Fatalf("outcome=%s state=%s attempts=%d failed_at=%v", out, st, a, failedAt)
		}
		if out, _, _ := e.callVerify(t, c.ID, tech, e.macFor(c.ID, e.send.last())); out != "refused" {
			t.Fatalf("the right code after the cap: %q", out)
		}
	})
}

// N6.
func Test_verify_replay_refused(t *testing.T) {
	each(t, nil, func(t *testing.T, e *env) {
		c, _ := e.issue(t, tech, user, false)
		code := e.send.last()
		if err := e.verify(c.ID, tech, code); err != nil {
			t.Fatal(err)
		}
		_, _, v1, u1, _ := e.rowState(t, c.ID)
		out, _, err := e.callVerify(t, c.ID, tech, e.macFor(c.ID, code))
		if err != nil || out != "refused" {
			t.Fatalf("replay: %q %v", out, err)
		}
		if _, _, v2, u2, _ := e.rowState(t, c.ID); !v1.Equal(*v2) || !u1.Equal(*u2) {
			t.Fatal("a replay moved the window")
		}
	})
}

// N7. Expiry follows the database clock whatever the application clock says, through Verify and the function.
func Test_verify_function_expiry_uses_db_clock(t *testing.T) {
	each(t, nil, func(t *testing.T, e *env) {
		e.advance(time.Hour) // an app clock far ahead must not expire a live challenge
		live := e.seedChallenge(t, tech, user, "123456", 30*time.Second)
		if err := e.verify(live, tech, "123456"); err != nil {
			t.Fatalf("live challenge, app clock +1h: %v", err)
		}
		e.advance(-70 * time.Minute) // an app clock behind must not revive an expired one
		dying := e.seedChallenge(t, tech, user2, "654321", time.Second)
		direct := e.seedChallenge(t, tech, guid3, "111111", time.Second)
		e.waitExpired(t, dying)
		e.waitExpired(t, direct)
		if err := e.verify(dying, tech, "654321"); !errors.Is(err, ErrRefused) {
			t.Fatalf("expired challenge, app clock -10m, Verify: %v", err)
		}
		out, _, err := e.callVerify(t, direct, tech, e.macFor(direct, "111111"))
		if err != nil || out != "expired" {
			t.Fatalf("expired challenge, function: %q %v", out, err)
		}
		if st, _, _, _, _ := e.rowState(t, direct); st != "expired" {
			t.Fatalf("state = %s", st)
		}
	})
}

// N8. A TOTP row moves to verified only with the guard's same-row proof (hardening, not a proof of the code).
func Test_totp_verified_needs_same_row_proof(t *testing.T) {
	each(t, nil, func(t *testing.T, e *env) {
		e.v.TOTP = &fakeTOTP{usable: true, code: "123456"}
		refused := func(name, sql string, args ...any) {
			t.Helper()
			if err := e.asApp(sql, args...); pgCode(err) != "AD403" {
				t.Errorf("%s: want AD403, got %v", name, err)
			}
		}
		a := e.issueTOTPFor(t, user)
		refused("no attempt charged", directVerify, a.ID, 0, e.ten.String())
		refused("stale verified_at", `UPDATE public.helpdesk_caller_verifications SET state = 'verified', attempts = 1,
  verified_at = pg_catalog.clock_timestamp() - interval '1 minute', authorised_until = pg_catalog.clock_timestamp() + interval '4 minutes'
WHERE tenant_id = $1::uuid AND id = $2::uuid`, e.ten.String(), a.ID)
		refused("window not five minutes", `UPDATE public.helpdesk_caller_verifications SET state = 'verified', attempts = 1,
  verified_at = pg_catalog.clock_timestamp(), authorised_until = pg_catalog.clock_timestamp() + interval '1 hour'
WHERE tenant_id = $1::uuid AND id = $2::uuid`, e.ten.String(), a.ID)

		b := e.issueTOTPFor(t, user2)
		for n := 1; n <= MaxAttempts; n++ { // attempts rise by one per UPDATE
			if err := e.asApp(`UPDATE public.helpdesk_caller_verifications SET attempts = $3 WHERE tenant_id = $1::uuid AND id = $2::uuid`, e.ten.String(), b.ID, n); err != nil {
				t.Fatal(err)
			}
		}
		refused("attempts already 3", directVerify, b.ID, 3, e.ten.String())

		dying := e.seedTOTP(t, guid3, time.Second)
		e.waitExpired(t, dying)
		refused("past expiry", directVerify, dying, 1, e.ten.String())

		if err := e.asApp(directVerify, a.ID, 1, e.ten.String()); err != nil {
			t.Fatalf("full same-row proof refused for a TOTP: %v", err)
		}
		if st, _, _, _, _ := e.rowState(t, a.ID); st != "verified" {
			t.Fatalf("state = %s", st)
		}
	})
}

// N9. A TOTP verify is independent of the application clock: the window comes from the database.
func Test_totp_verify_independent_of_app_clock(t *testing.T) {
	each(t, nil, func(t *testing.T, e *env) {
		e.v.TOTP = &fakeTOTP{usable: true, code: "123456"}
		for i, skew := range []time.Duration{time.Hour, -time.Hour} {
			e.advance(skew)
			guid := []string{user, user2}[i]
			c := e.issueTOTPFor(t, guid)
			got, err := e.v.Verify(context.Background(), VerifyInput{Tenant: e.ten, Technician: tech, ChallengeID: c.ID, Code: "123456"})
			if err != nil {
				t.Fatalf("skew %v: %v", skew, err)
			}
			_, _, v, u, _ := e.rowState(t, c.ID)
			now := e.dbClock(t)
			if u.Sub(*v) != VerifiedWindow || !within(*v, now, 10*time.Second) || !within(got.Until, *u, time.Second) {
				t.Fatalf("skew %v: verified_at=%v until=%v returned=%v db now=%v", skew, v, u, got.Until, now)
			}
			e.advance(-skew)
		}
	})
}

// N10.
func Test_verify_cross_tenant_refused(t *testing.T) {
	each(t, nil, func(t *testing.T, e *env) {
		c, _ := e.issue(t, tech, user, false)
		other := tenanttest.Seed(t, e.owner, "B")
		var out string
		err := e.db.WithTenant(context.Background(), other, func(ctx context.Context, tx store.Tx) error {
			return tx.QueryRow(ctx, `SELECT outcome FROM public.helpdesk_cv_verify($1::uuid, $2, $3)`, c.ID, tech, e.macFor(c.ID, e.send.last())).Scan(&out)
		})
		if err != nil || out != "refused" {
			t.Fatalf("another tenant's id: %q %v", out, err)
		}
		if st, n, _, _, _ := e.rowState(t, c.ID); st != "issued" || n != 0 {
			t.Fatalf("state=%s attempts=%d", st, n)
		}
	})
}

// N11. With no tenant context the function raises 42501 (WithPlatform: the registry's platformPaths entry).
func Test_verify_no_tenant_context_refused(t *testing.T) {
	each(t, nil, func(t *testing.T, e *env) {
		err := e.db.WithPlatform(context.Background(), "test: the verify function refuses a call with no tenant", func(ctx context.Context, tx store.Tx) error {
			var out string
			return tx.QueryRow(ctx, `SELECT outcome FROM public.helpdesk_cv_verify($1::uuid, $2, $3)`,
				"99999999-0000-4000-8000-000000000000", tech, make([]byte, 32)).Scan(&out)
		})
		if pgCode(err) != "42501" {
			t.Fatalf("want 42501, got %v", err)
		}
	})
}

// N12. The runtime role cannot set the window on an issued row; the function's own transition still does.
func Test_app_role_cannot_preset_verified_window(t *testing.T) {
	each(t, nil, func(t *testing.T, e *env) {
		c, _ := e.issue(t, tech, user, false)
		err := e.asApp(`UPDATE public.helpdesk_caller_verifications SET verified_at = pg_catalog.clock_timestamp(),
  authorised_until = pg_catalog.clock_timestamp() + interval '5 minutes' WHERE tenant_id = $1::uuid AND id = $2::uuid`, e.ten.String(), c.ID)
		if pgCode(err) != "AD403" {
			t.Fatalf("the window was pre-set: %v", err)
		}
		if err := e.verify(c.ID, tech, e.send.last()); err != nil {
			t.Fatalf("the function's transition: %v", err)
		}
		if st, _, v, u, _ := e.rowState(t, c.ID); st != "verified" || v == nil || u == nil {
			t.Fatalf("state=%s window=%v..%v", st, v, u)
		}
	})
}

// N13. Issue and Verify decide every time-based rule on the database clock, one reading per transaction: with the
// application clock an hour ahead or behind, the stored times, the expired-row sweep, the pause and the quota behave
// as at no skew.
func Test_issue_and_verify_use_one_db_clock_per_transaction(t *testing.T) {
	each(t, nil, func(t *testing.T, e *env) {
		g := func(n int) string { return fmt.Sprintf("aaaaaaaa-0000-4000-8000-%012d", n) }
		for i, skew := range []time.Duration{time.Hour, -time.Hour} {
			e.advance(skew)
			who := fmt.Sprintf("tech-skew-%d", i)
			base := i * 20

			// Stored times are database time.
			c, err := e.issue(t, who, g(base), false)
			if err != nil {
				t.Fatalf("skew %v: %v", skew, err)
			}
			var created, expires time.Time
			if err := e.db.WithTenant(context.Background(), e.ten, func(ctx context.Context, tx store.Tx) error {
				return tx.QueryRow(ctx, `SELECT created_at, expires_at FROM public.helpdesk_caller_verifications WHERE id = $1::uuid`, c.ID).Scan(&created, &expires)
			}); err != nil {
				t.Fatal(err)
			}
			if now := e.dbClock(t); !within(created, now, 10*time.Second) || expires.Sub(created) != Lifetime {
				t.Fatalf("skew %v: created=%v expires=%v db now=%v", skew, created, expires, now)
			}

			// Sweep: a challenge past its expiry is expired by the next Issue, not re-attached to.
			sweeper := who + "-sweep"
			dying := e.seedChallenge(t, sweeper, g(base+1), "123456", time.Second)
			e.waitExpired(t, dying)
			again, err := e.issue(t, sweeper, g(base+1), false)
			if err != nil || again.Reused || again.ID == dying {
				t.Fatalf("skew %v: sweep: %+v %v", skew, again, err)
			}
			if st, _, _, _, _ := e.rowState(t, dying); st != "expired" {
				t.Fatalf("skew %v: swept row is %s", skew, st)
			}

			// Quota: three issues per target per hour, the fourth refused.
			quota := who + "-quota"
			for k := 0; k < TargetIssuesPerHour; k++ {
				if _, err := e.issue(t, quota, g(base+2), true); err != nil {
					t.Fatalf("skew %v: issue %d: %v", skew, k+1, err)
				}
			}
			if _, err := e.issue(t, quota, g(base+2), true); !errors.Is(err, ErrQuota) {
				t.Fatalf("skew %v: quota: %v", skew, err)
			}

			// Pause: five failed challenges in the hour pause the technician.
			for k := 0; k < TechFailedPerHour; k++ {
				f, err := e.issue(t, who, g(base+3+k), false)
				if err != nil {
					t.Fatalf("skew %v: failing issue %d: %v", skew, k, err)
				}
				for j := 0; j < MaxAttempts; j++ {
					_ = e.verify(f.ID, who, wrong(e.send.last()))
				}
			}
			if _, err := e.issue(t, who, g(base+9), false); !errors.Is(err, ErrPaused) {
				t.Fatalf("skew %v: pause: %v", skew, err)
			}
			e.advance(-skew)
		}
	})
}
