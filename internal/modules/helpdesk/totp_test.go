package helpdesk

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"encoding/json/v2"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/authn"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/keys"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

type dekSource struct{ b []byte }

func (d dekSource) DEK(_ context.Context, _ store.Tx, _ tenant.ID, version uint32) (keys.DEK, error) {
	if version == 0 {
		version = 1
	}
	return keys.DEKFromBytes(version, append([]byte(nil), d.b...))
}

// skew moves only the authn clock: the challenge table's insert guard holds created_at to the wall clock,
// so "the notice was accepted 25 h ago" is staged by backdating the acceptance, not by advancing time.
var skew time.Duration

type recNotices struct {
	mu sync.Mutex
	ns []Notice
}

func (r *recNotices) Raise(_ context.Context, _ store.Tx, _ tenant.ID, n Notice) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ns = append(r.ns, n)
	return nil
}
func (r *recNotices) n() int { r.mu.Lock(); defer r.mu.Unlock(); return len(r.ns) }

// totp is RFC 6238, SHA-1, 6 digits, 30 s: the only parameters v1 has.
func totp(seed []byte, at time.Time) string {
	var c [8]byte
	binary.BigEndian.PutUint64(c[:], uint64(at.Unix()/30))
	m := hmac.New(sha1.New, seed)
	m.Write(c[:])
	h := m.Sum(nil)
	o := h[len(h)-1] & 0x0f
	n := (uint32(h[o]&0x7f)<<24 | uint32(h[o+1])<<16 | uint32(h[o+2])<<8 | uint32(h[o+3])) % 1_000_000
	return string([]byte{byte('0' + n/100000%10), byte('0' + n/10000%10), byte('0' + n/1000%10), byte('0' + n/100%10), byte('0' + n/10%10), byte('0' + n%10)})
}

// totpEnv enables FactorTOTP over the real authn enrolment and enrols a directory user's TOTP, notice pending.
func totpEnv(t *testing.T, e *env, guid string) (svc *authn.Service, id string, seed []byte) {
	t.Helper()
	skew = 0
	if e.v.TOTP == nil {
		dek := make([]byte, keys.DEKSize)
		_, _ = rand.Read(dek)
		svc = &authn.Service{Keys: dekSource{dek}, Failures: e.db, Now: func() time.Time { e.clockM.Lock(); defer e.clockM.Unlock(); return e.now.Add(skew) }}
		e.v.TOTP = AuthnTOTP{Svc: svc}
		e.v.Notices = &recNotices{}
	}
	svc = e.v.TOTP.(AuthnTOTP).Svc
	sub := authn.Subject{ConnectionID: conn, ObjectGUID: guid}
	if err := e.db.WithTenant(context.Background(), e.ten, func(ctx context.Context, tx store.Tx) error {
		p, err := svc.Enroll(ctx, tx, e.ten, sub, "phone")
		id = p.ID
		p.Seed.Expose(func(b []byte) { seed, err = base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(string(b)) })
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.db.WithTenant(context.Background(), e.ten, func(ctx context.Context, tx store.Tx) error {
		return svc.Activate(ctx, tx, e.ten, id, totp(seed, e.now))
	}); err != nil {
		t.Fatal(err)
	}
	e.advance(time.Minute) // the activation step is spent; later codes use later steps
	return svc, id, seed
}

// notice records the transport's outcome, then (for an accepted notice) ages the window as if it had been
// accepted `ago` earlier. The database stamps the window from its own clock, so ageing is a privileged,
// test-only step: the owner role switches the guard off for exactly this statement.
func (e *env) notice(t *testing.T, svc *authn.Service, id string, o authn.NoticeState, ago time.Duration) {
	t.Helper()
	if err := e.db.WithTenant(context.Background(), e.ten, func(ctx context.Context, tx store.Tx) error {
		return svc.RecordNotice(ctx, tx, e.ten, id, o)
	}); err != nil {
		t.Fatal(err)
	}
	if o != authn.NoticeSent || ago == 0 {
		return
	}
	if _, err := tenant.Parse(id); err != nil {
		t.Fatal(err)
	}
	sql := fmt.Sprintf(`ALTER TABLE public.authn_authenticator_enrollments DISABLE TRIGGER authn_enrollments_guard;
		SELECT set_config('app.tenant_id', '%s', false);
		UPDATE public.authn_authenticator_enrollments SET notice_accepted_at = notice_accepted_at - interval '%d seconds',
		  cooling_off_until = cooling_off_until - interval '%d seconds' WHERE id = '%s'::uuid;
		ALTER TABLE public.authn_authenticator_enrollments ENABLE TRIGGER authn_enrollments_guard`, e.ten, int(ago.Seconds()), int(ago.Seconds()), id)
	if err := e.owner(context.Background(), sql); err != nil {
		t.Fatal(err)
	}
}

func (e *env) issueTOTP(guid string) (Challenge, error) {
	return e.v.Issue(context.Background(), IssueInput{Tenant: e.ten, Technician: tech, Target: Target{conn, guid}, Factor: FactorTOTP})
}

// T-2144 acceptance 2 (DM-37.I7, I9): a just-enrolled TOTP cannot verify a caller; the refusal sends nothing,
// spends no quota, leaves an audit event and raises a notice. 23 h after the notice was accepted it is still
// refused; 25 h after, it verifies.
func Test_totp_cooling_off_blocks_and_raises_notice(t *testing.T) {
	const (
		u23 = "66666666-6666-4666-8666-666666666666"
		u25 = "77777777-7777-4777-8777-777777777777"
	)
	each(t, nil, func(t *testing.T, e *env) {
		svc, id, seed := totpEnv(t, e, user)
		notices := e.v.Notices.(*recNotices)

		// Notice not yet accepted: the clock has not started.
		if _, err := e.issueTOTP(user); !errors.Is(err, ErrCoolingOff) {
			t.Fatalf("pending notice: %v", err)
		}
		e.notice(t, svc, id, authn.NoticeSent, 0)
		for i := 0; i < 4; i++ { // more than the 3 issues per hour: refusals must not spend quota
			if _, err := e.issueTOTP(user); !errors.Is(err, ErrCoolingOff) {
				t.Fatalf("just enrolled, try %d: %v", i, err)
			}
		}
		if notices.n() != 5 || len(e.sink.kind(KindCoolingOff)) != 5 {
			t.Fatalf("notices=%d audit=%d, want 5 each", notices.n(), len(e.sink.kind(KindCoolingOff)))
		}
		if notices.ns[0].Technician != tech || notices.ns[0].Target != (Target{conn, user}) || notices.ns[0].Kind != NoticeCoolingOff {
			t.Fatalf("notice = %+v", notices.ns[0])
		}
		if e.send.count() != 0 {
			t.Fatal("a refusal sent a message")
		}

		svc23, id23, _ := totpEnv(t, e, u23)
		e.notice(t, svc23, id23, authn.NoticeSent, 23*time.Hour)
		if _, err := e.issueTOTP(u23); !errors.Is(err, ErrCoolingOff) {
			t.Fatalf("23 h: %v", err)
		}

		svc25, id25, seed25 := totpEnv(t, e, u25)
		e.notice(t, svc25, id25, authn.NoticeSent, 25*time.Hour)
		c, err := e.issueTOTP(u25)
		if err != nil || c.Factor != FactorTOTP || c.Masked != "authenticator app" || e.send.count() != 0 {
			t.Fatalf("25 h: %+v %v sent=%d", c, err, e.send.count())
		}
		if err := e.verify(c.ID, tech, wrong(totp(seed25, e.now))); !errors.Is(err, ErrRefused) {
			t.Fatalf("wrong code: %v", err)
		}
		if err := e.verify(c.ID, tech, totp(seed25, e.now)); err != nil {
			t.Fatalf("right code: %v", err)
		}
		var enrolled *time.Time
		_ = e.db.WithTenant(context.Background(), e.ten, func(ctx context.Context, tx store.Tx) error {
			return tx.QueryRow(ctx, `SELECT factor_enrolled_at FROM public.helpdesk_caller_verifications WHERE id = $1::uuid`, c.ID).Scan(&enrolled)
		})
		if enrolled == nil {
			t.Fatal("factor age not recorded for the badge")
		}
		_ = seed
	})
}

// A failed or abandoned notice means the factor is never usable, and it is not distinguishable from no factor.
func Test_totp_without_delivered_notice_is_unavailable(t *testing.T) {
	each(t, nil, func(t *testing.T, e *env) {
		svc, id, _ := totpEnv(t, e, user)
		e.notice(t, svc, id, authn.NoticeFailed, 0)
		e.advance(48 * time.Hour)
		if _, err := e.issueTOTP(user); !errors.Is(err, ErrNoDestination) {
			t.Fatalf("failed notice: %v", err)
		}
		if _, err := e.issueTOTP(user2); !errors.Is(err, ErrNoDestination) {
			t.Fatalf("no enrolment: %v", err)
		}
	})
}

// Without its ports TOTP is not offered, rather than silently allowed.
func Test_totp_disabled_without_ports(t *testing.T) {
	each(t, nil, func(t *testing.T, e *env) {
		if _, err := e.issueTOTP(user); !errors.Is(err, ErrNoDestination) {
			t.Fatalf("got %v", err)
		}
	})
}

// T-2144 acceptance 1: one verified challenge authorises the combined unlock + reset as ONE operation. It is
// bound to that operation and target, covers only the Actions named, and is spent once.
func Test_unlock_and_reset_grant_is_one_bound_operation(t *testing.T) {
	each(t, nil, func(t *testing.T, e *env) {
		c, _ := e.issue(t, tech, user, false)
		if err := e.verify(c.ID, tech, e.send.last()); err != nil {
			t.Fatal(err)
		}
		both := []string{"ad.user.resetPassword", "ad.user.unlock"}
		a := AuthoriseInput{Tenant: e.ten, Technician: tech, ChallengeID: c.ID, Target: Target{conn, user}, Actions: both, Operation: "op-1"}
		bad := a
		bad.Actions = []string{"ad.user.resetPassword", "ad.user.disable"}
		if _, err := e.v.Authorise(context.Background(), bad); !errors.Is(err, ErrRefused) {
			t.Fatalf("one foreign Action must refuse the whole grant: %v", err)
		}
		bad.Actions = nil
		if _, err := e.v.Authorise(context.Background(), bad); !errors.Is(err, ErrRefused) {
			t.Fatalf("no Actions: %v", err)
		}
		g, err := e.v.Authorise(context.Background(), a)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.v.Authorise(context.Background(), a); !errors.Is(err, ErrRefused) {
			t.Fatalf("a second spend of the challenge: %v", err)
		}
		mk := func(action, op, guid string) operation.Request {
			in, _ := json.Marshal(map[string]any{"connectionId": conn, "objectGuid": guid})
			return operation.Request{Tenant: e.ten, Action: operation.ActionID(action), Input: in, Operation: step.OperationID(op),
				Actor: authority.Chain{Requester: authority.Principal{ID: authority.PrincipalID(tech), Kind: authority.Human}}}
		}
		for _, act := range both {
			if r, err := g.Bind(mk(act, "op-1", user)); err != nil || !r.FreshStepUp {
				t.Fatalf("%s in its operation: %v", act, err)
			}
		}
		for name, r := range map[string]operation.Request{
			"another operation": mk("ad.user.unlock", "op-2", user),
			"another target":    mk("ad.user.unlock", "op-1", user2),
			"another Action":    mk("ad.user.disable", "op-1", user),
		} {
			if _, err := g.Bind(r); !errors.Is(err, ErrRefused) {
				t.Fatalf("%s: %v", name, err)
			}
		}
		if ev := e.sink.kind(KindConsumed); len(ev) != 1 {
			t.Fatalf("consumed events = %d, want 1", len(ev))
		}
		if got := g.Actions(); len(got) != 2 {
			t.Fatalf("Actions = %v", got)
		}
	})
}
