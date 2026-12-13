package jobs

import (
	"context"
	"encoding/json/v2"
	"errors"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

const (
	loopOwnerA = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	loopOwnerB = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
)

func noOwners(context.Context, store.Tx) ([]string, error) { return nil, nil }

func noLoopRun(context.Context, store.Tx, Claimed, string) (time.Duration, error) {
	return time.Minute, nil
}

func TestSelfSchedulingRefusesBadConfig(t *testing.T) {
	ok := SelfScheduling{Kind: "test.loop", Timeout: time.Minute, Owners: noOwners, Run: noLoopRun}
	for name, mutate := range map[string]func(*SelfScheduling){
		"no owners":       func(s *SelfScheduling) { s.Owners = nil },
		"no run":          func(s *SelfScheduling) { s.Run = nil },
		"no timeout":      func(s *SelfScheduling) { s.Timeout = 0 },
		"jitter negative": func(s *SelfScheduling) { s.Jitter = -0.1 },
		"jitter too big":  func(s *SelfScheduling) { s.Jitter = 0.6 },
		"long kind":       func(s *SelfScheduling) { s.Kind = "k" + string(make([]byte, 100)) },
	} {
		s := ok
		mutate(&s)
		if _, err := s.Register(NewRegistry(), &store.DB{}); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: Register = %v, want ErrInvalid", name, err)
		}
	}
	if _, err := ok.Register(NewRegistry(), nil); !errors.Is(err, ErrInvalid) {
		t.Errorf("no db: Register = %v, want ErrInvalid", err)
	}
	reg := NewRegistry()
	if _, err := ok.Register(reg, &store.DB{}); err != nil {
		t.Fatal(err)
	}
	k, found := reg.Lookup("test.loop")
	if !found || k.Mode != ModeDefault || k.Platform {
		t.Fatalf("registered kind = %+v, %v; want a tenant ModeDefault kind", k, found)
	}
	// A payload is (tenant, owner id) only.
	tid := tenant.New().String()
	for args, want := range map[string]bool{
		`{"tenant_id":"` + tid + `","owner_id":"` + loopOwnerA + `"}`:           true,
		`{"tenant_id":"` + tid + `"}`:                                           false,
		`{"tenant_id":"` + tid + `","owner_id":"x"}`:                            false,
		`{"tenant_id":"` + tid + `","owner_id":"` + loopOwnerA + `","url":"u"}`: false,
	} {
		if err := k.ValidateArgs([]byte(args)); (err == nil) != want {
			t.Errorf("ValidateArgs(%s) = %v, want ok %v", args, err, want)
		}
	}
}

func TestSelfSchedulingDelay(t *testing.T) {
	for name, c := range map[string]struct {
		next         time.Duration
		jitter, rand float64
		want         time.Duration
	}{
		"low end":        {time.Minute, 0.1, 0, 54 * time.Second},
		"middle":         {time.Minute, 0.1, 0.5, time.Minute},
		"high end":       {time.Minute, 0.1, 1, 66 * time.Second},
		"no jitter":      {time.Minute, 0, 1, time.Minute},
		"floor":          {0, 0.1, 0, MinLoopDelay},
		"ceiling":        {48 * time.Hour, 0.1, 1, MaxLoopDelay},
		"floor a jitter": {MinLoopDelay, 0.5, 0, MinLoopDelay},
	} {
		if got := loopDelay(c.next, c.jitter, c.rand); got != c.want {
			t.Errorf("%s: loopDelay = %v, want %v", name, got, c.want)
		}
	}
}

func TestLoopKeysIncludeTheTenant(t *testing.T) {
	a, b := tenant.New(), tenant.New()
	keys := map[string]bool{
		loopKey(a, loopOwnerA): true, loopKey(b, loopOwnerA): true, loopKey(a, loopOwnerB): true,
	}
	locks := map[string]bool{
		loopLock("x.poll", a, loopOwnerA): true, loopLock("x.poll", b, loopOwnerA): true,
		loopLock("x.poll", a, loopOwnerB): true, loopLock("y.poll", a, loopOwnerA): true,
	}
	if len(keys) != 3 || len(locks) != 4 {
		t.Fatalf("keys %v locks %v are not distinct", keys, locks)
	}
}

func TestTokenCacheIsKeyedByTenantAndOwner(t *testing.T) {
	a, b := tenant.New(), tenant.New()
	var c TokenCache[string]
	now := t0
	c.Put(a, loopOwnerA, 1, "tok-a", now.Add(time.Hour))
	get := func(tid tenant.ID, owner string, version int64, at time.Time) string {
		v, _ := c.Get(tid, owner, version, at)
		return v
	}
	if got := get(a, loopOwnerA, 1, now); got != "tok-a" {
		t.Fatalf("hit = %q", got)
	}
	if get(b, loopOwnerA, 1, now) != "" || get(a, loopOwnerB, 1, now) != "" {
		t.Fatal("another tenant or owner read the token")
	}
	if get(a, loopOwnerA, 1, now.Add(time.Hour)) != "" {
		t.Fatal("an expired token was returned")
	}
	c.Put(a, loopOwnerA, 1, "tok-a", now.Add(time.Hour))
	if get(a, loopOwnerA, 2, now) != "" || get(a, loopOwnerA, 1, now) != "" {
		t.Fatal("a credential version change must drop the token (FR-07)")
	}
	c.Put(a, loopOwnerA, 2, "tok-2", now.Add(time.Hour))
	c.Drop(a, loopOwnerA)
	if get(a, loopOwnerA, 2, now) != "" {
		t.Fatal("a dropped token was returned")
	}
}

// liveLoopTx is a transaction in which the loop already has a live job. It records the statements run.
type liveLoopTx struct {
	store.Tx
	sql []string
}

func (f *liveLoopTx) QueryRow(_ context.Context, sql string, _ ...any) store.Row {
	f.sql = append(f.sql, sql)
	return liveLoopRow{}
}

type liveLoopRow struct{}

func (liveLoopRow) Scan(dest ...any) error {
	switch d := dest[0].(type) {
	case *bool:
		*d = true
	case *int64:
		*d = 1
	}
	return nil
}

// A run holds an uncommitted update of its loop's row, and an INSERT on that key waits for it: Ensure
// must find the live job by reading and then write nothing.
func TestEnsureOnlyReadsWhenTheLoopIsLive(t *testing.T) {
	loop, err := SelfScheduling{Kind: "test.loop", Timeout: time.Minute, Owners: noOwners, Run: noLoopRun}.Register(NewRegistry(), &store.DB{})
	if err != nil {
		t.Fatal(err)
	}
	tx := &liveLoopTx{}
	created, err := loop.Ensure(context.Background(), tx, tenant.New(), loopOwnerA)
	if err != nil || created {
		t.Fatalf("Ensure = %v, %v; want false, nil", created, err)
	}
	if len(tx.sql) != 1 || !strings.HasPrefix(tx.sql[0], "SELECT") {
		t.Fatalf("statements = %q; want one read and no write", tx.sql)
	}
}

// ---- PostgreSQL ------------------------------------------------------------------------------

// loopEnv is a database with a tenant table of loop owners under RLS, as a connections table is.
type loopEnv struct {
	*env
	runs  atomic.Int64
	delay time.Duration
	fail  error
}

func newLoopEnv(t *testing.T, e *env) *loopEnv {
	t.Helper()
	for _, q := range []string{
		`CREATE TABLE public.t_loop_owners (tenant_id uuid NOT NULL, id uuid NOT NULL, PRIMARY KEY (tenant_id, id))`,
		`ALTER TABLE public.t_loop_owners ENABLE ROW LEVEL SECURITY`,
		`CREATE POLICY t_loop_owners_tenant ON public.t_loop_owners USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)`,
		`GRANT SELECT ON public.t_loop_owners TO activediq_app`,
	} {
		if err := e.d.ExecOwner(context.Background(), q); err != nil {
			t.Fatal(err)
		}
	}
	return &loopEnv{env: e, delay: time.Minute}
}

func (l *loopEnv) own(t *testing.T, tid tenant.ID, owner string) {
	t.Helper()
	if err := l.d.ExecOwner(context.Background(), `INSERT INTO public.t_loop_owners VALUES ($1, $2)`, tid.String(), owner); err != nil {
		t.Fatal(err)
	}
}

// listLoopOwners is the test kind's Owners: row-level security limits it to the transaction's tenant.
func listLoopOwners(ctx context.Context, tx store.Tx) ([]string, error) {
	rows, err := tx.Query(ctx, `SELECT id::text FROM public.t_loop_owners ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// loop registers the test loop in a new registry, as one server process does.
func (l *loopEnv) loop(t *testing.T) (*Loop, *Runner) {
	t.Helper()
	reg := NewRegistry()
	loop, err := SelfScheduling{
		Kind: "test.loop", Timeout: time.Minute, Jitter: 0.1,
		Owners: listLoopOwners,
		Run: func(context.Context, store.Tx, Claimed, string) (time.Duration, error) {
			l.runs.Add(1)
			return l.delay, l.fail
		},
	}.Register(reg, l.db)
	if err != nil {
		t.Fatal(err)
	}
	return loop, NewRunner(l.db, reg)
}

func (l *loopEnv) ensure(t *testing.T, loop *Loop, tid tenant.ID, owner string) bool {
	t.Helper()
	var created bool
	if err := l.inTenant(t, tid, func(ctx context.Context, tx store.Tx) (err error) {
		created, err = loop.Ensure(ctx, tx, tid, owner)
		return
	}); err != nil {
		t.Fatalf("ensure: %v", err)
	}
	return created
}

func (l *loopEnv) strings(t *testing.T, q string) []string {
	t.Helper()
	got, err := l.d.OwnerStrings(context.Background(), q)
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(got)
	return got
}

// live counts the loop jobs that are queued or running, per tenant and owner.
func (l *loopEnv) live(t *testing.T) []string {
	t.Helper()
	return l.strings(t, `SELECT tenant_id::text || '/' || (args->>'owner_id') || ' x' || count(*) FROM public.jobs
WHERE kind = 'test.loop' AND state IN ('available', 'running') GROUP BY tenant_id, args->>'owner_id'`)
}

func (l *loopEnv) execute(t *testing.T, r *Runner) Result {
	t.Helper()
	res, err := r.Execute(context.Background(), l.claimOne(t, "test.loop", time.Minute))
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	return res
}

func (l *loopEnv) makeDue(t *testing.T) {
	t.Helper()
	if err := l.d.ExecOwner(context.Background(), `UPDATE public.jobs SET run_at = now() WHERE state = 'available'`); err != nil {
		t.Fatal(err)
	}
}

func Test_poll_job_single_loop(t *testing.T) {
	each(t, func(t *testing.T, e *env) {
		l := newLoopEnv(t, e)
		l.own(t, e.a, loopOwnerA)
		first, r1 := l.loop(t)
		if !l.ensure(t, first, e.a, loopOwnerA) {
			t.Fatal("the first Ensure created nothing")
		}
		second, r2 := l.loop(t) // a second server instance, or this one after a restart
		if l.ensure(t, second, e.a, loopOwnerA) {
			t.Fatal("a second loop was created")
		}
		want := []string{e.a.String() + "/" + loopOwnerA + " x1"}

		// Each completion leaves exactly one successor, due after the interval within the jitter.
		for i, r := range []*Runner{r1, r2, r1} {
			if res := l.execute(t, r); res != Completed {
				t.Fatalf("run %d = %s", i, res)
			}
			if got := l.live(t); len(got) != 1 || got[0] != want[0] {
				t.Fatalf("run %d left %v, want %v", i, got, want)
			}
			ok := l.strings(t, `SELECT (run_at - updated_at BETWEEN interval '53 seconds' AND interval '75 seconds')::text
FROM public.jobs WHERE state = 'available'`)
			if len(ok) != 1 || ok[0] != "true" {
				t.Fatalf("run %d: the successor is not due in about a minute: %v", i, ok)
			}
			l.makeDue(t)
		}
		if got := l.runs.Load(); got != 3 {
			t.Fatalf("runs = %d, want 3", got)
		}

		// A failed run is retried as the same loop: no successor beside it, and the key is kept.
		l.fail = errors.New("boom")
		if res := l.execute(t, r1); res != Retried {
			t.Fatalf("failing run = %s", res)
		}
		if l.ensure(t, first, e.a, loopOwnerA) {
			t.Fatal("a loop beside the retrying one was created")
		}
		l.fail = nil
		l.makeDue(t)

		// While another holder has the lease the run does nothing and tries again later.
		before := l.runs.Load()
		held := make(chan struct{})
		release := make(chan struct{})
		done := make(chan error, 1)
		go func() {
			done <- e.db.WithTenant(context.Background(), e.a, func(ctx context.Context, tx store.Tx) error {
				if ok, err := lockLoop(ctx, tx, loopLock("test.loop", e.a, loopOwnerA)); err != nil || !ok {
					return errors.Join(errors.New("the lease was not free"), err)
				}
				close(held)
				<-release
				return nil
			})
		}()
		select {
		case <-held:
		case err := <-done:
			t.Fatal(err)
		}
		res := l.execute(t, r1)
		close(release)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if res != Completed || l.runs.Load() != before {
			t.Fatalf("run under another's lease = %s, runs %d -> %d; want completed without running", res, before, l.runs.Load())
		}
		if got := l.live(t); len(got) != 1 || got[0] != want[0] {
			t.Fatalf("after a held lease: %v", got)
		}

		// A run that says stop leaves no successor.
		l.makeDue(t)
		l.delay = StopLoop
		if res := l.execute(t, r2); res != Completed {
			t.Fatalf("stopping run = %s", res)
		}
		if got := l.live(t); len(got) != 0 {
			t.Fatalf("a stopped loop is still queued: %v", got)
		}
	})
}

func Test_poll_job_cross_tenant_refused(t *testing.T) {
	each(t, func(t *testing.T, e *env) {
		l := newLoopEnv(t, e)
		l.own(t, e.b, loopOwnerB)
		loop, r := l.loop(t)
		ctx := context.Background()

		// Tenant A's transaction cannot start a loop for tenant B.
		err := l.inTenant(t, e.a, func(ctx context.Context, tx store.Tx) error {
			_, err := loop.Ensure(ctx, tx, e.b, loopOwnerB)
			return err
		})
		if !errors.Is(err, ErrCrossTenant) {
			t.Fatalf("A ensuring B's loop = %v, want ErrCrossTenant", err)
		}
		// A job of tenant A whose payload names tenant B's owner is discarded and Run never sees it.
		l.ensure(t, loop, e.a, loopOwnerB)
		c := l.claimOne(t, "test.loop", time.Minute)
		var args map[string]string
		if err := json.Unmarshal(c.Args, &args); err != nil || args["owner_id"] != loopOwnerB || args["tenant_id"] != e.a.String() || len(args) != 2 {
			t.Fatalf("payload = %v, %v", args, err)
		}
		res, err := r.Execute(ctx, c)
		if err != nil || res != Discarded {
			t.Fatalf("A's job naming B's owner = %s, %v; want discarded", res, err)
		}
		if code := l.code(t, c.ID); code != "loop_owner_not_active" {
			t.Fatalf("code = %q", code)
		}
		if l.runs.Load() != 0 || len(l.live(t)) != 0 {
			t.Fatalf("runs = %d, live = %v; want nothing", l.runs.Load(), l.live(t))
		}
		// A claimed job carrying the other tenant is fenced by the queue itself.
		l.ensure(t, loop, e.b, loopOwnerB)
		c = l.claimOne(t, "test.loop", time.Minute)
		c.Tenant = e.a
		if res, err := r.Execute(ctx, c); err != nil || res != Lost {
			t.Fatalf("a claim moved to another tenant = %s, %v; want lost", res, err)
		}
		if l.runs.Load() != 0 {
			t.Fatal("Run was called for another tenant's claim")
		}
	})
}

func Test_poll_job_sweeper_recreates(t *testing.T) {
	each(t, func(t *testing.T, e *env) {
		l := newLoopEnv(t, e)
		l.own(t, e.a, loopOwnerA)
		l.own(t, e.b, loopOwnerB)
		loop, r := l.loop(t)
		ctx := context.Background()
		want := []string{e.a.String() + "/" + loopOwnerA + " x1", e.b.String() + "/" + loopOwnerB + " x1"}
		sort.Strings(want)
		sweep := func(created int) {
			t.Helper()
			got, err := loop.Sweep(ctx)
			if err != nil || got != created {
				t.Fatalf("Sweep = %d, %v; want %d", got, err, created)
			}
			if live := l.live(t); len(live) != 2 || live[0] != want[0] || live[1] != want[1] {
				t.Fatalf("live = %v, want %v", live, want)
			}
		}
		sweep(2) // one loop per tenant and owner, each in its own tenant
		sweep(0)

		// A lost job is re-derived (DM-43 I1).
		if err := l.d.ExecOwner(ctx, `DELETE FROM public.jobs`); err != nil {
			t.Fatal(err)
		}
		sweep(2)

		// A loop whose attempts ran out is re-created.
		if err := l.d.ExecOwner(ctx, `UPDATE public.jobs SET max_attempts = 1`); err != nil {
			t.Fatal(err)
		}
		l.fail = errors.New("boom")
		if res := l.execute(t, r); res != Exhausted {
			t.Fatalf("last attempt = %s", res)
		}
		sweep(1)

		// RunSweeper sweeps on the clock, under a platform lease.
		if err := l.d.ExecOwner(ctx, `DELETE FROM public.jobs`); err != nil {
			t.Fatal(err)
		}
		clock := &fakeClock{}
		sctx, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { defer close(done); loop.RunSweeper(sctx, clock, time.Minute) }()
		eventually(t, "the sweeper to wait", func() bool { return clock.requested(time.Minute) >= 1 })
		clock.fire(time.Minute)
		eventually(t, "the sweep", func() bool { return clock.requested(time.Minute) >= 2 })
		cancel()
		<-done
		if live := l.live(t); len(live) != 2 {
			t.Fatalf("after RunSweeper: %v", live)
		}
	})
}

// Ensure (an enable Action) and Sweep must not wait for a run in progress, whose transaction holds an
// uncommitted update of the loop's row for the whole poll.
func Test_poll_job_ensure_during_run(t *testing.T) {
	each(t, func(t *testing.T, e *env) {
		l := newLoopEnv(t, e)
		l.own(t, e.a, loopOwnerA)
		l.own(t, e.b, loopOwnerB)
		inRun, release := make(chan struct{}), make(chan struct{})
		finish := sync.OnceFunc(func() { close(release) })
		defer finish()
		reg := NewRegistry()
		loop, err := SelfScheduling{
			Kind: "test.loop", Timeout: time.Minute,
			Owners: listLoopOwners,
			Run: func(context.Context, store.Tx, Claimed, string) (time.Duration, error) {
				close(inRun)
				<-release
				return time.Minute, nil
			},
		}.Register(reg, l.db)
		if err != nil {
			t.Fatal(err)
		}
		l.ensure(t, loop, e.a, loopOwnerA)
		c := l.claimOne(t, "test.loop", time.Minute)
		done := make(chan error, 1)
		go func() { _, err := NewRunner(l.db, reg).Execute(context.Background(), c); done <- err }()
		select {
		case <-inRun:
		case err := <-done:
			t.Fatalf("the run ended before Run: %v", err)
		}
		// The deadline only bounds the failure: a call that waits for the run can never return before it.
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		l.own(t, e.a, loopOwnerB) // a second loop of the same tenant is missing
		var created bool
		err = l.db.WithTenant(ctx, e.a, func(ctx context.Context, tx store.Tx) (err error) {
			created, err = loop.Ensure(ctx, tx, e.a, loopOwnerA)
			return
		})
		if err != nil || created {
			t.Fatalf("Ensure during a run = %v, %v; want false, nil", created, err)
		}
		// The slow loop neither blocks the sweep nor rolls back its tenant's other loops.
		if n, err := loop.Sweep(ctx); err != nil || n != 2 {
			t.Fatalf("Sweep during a run = %d, %v; want 2", n, err)
		}
		// Another tenant's live loop is still refused, not reported as already running.
		err = l.db.WithTenant(ctx, e.b, func(ctx context.Context, tx store.Tx) error {
			_, err := loop.Ensure(ctx, tx, e.a, loopOwnerA)
			return err
		})
		if !errors.Is(err, ErrCrossTenant) {
			t.Fatalf("B ensuring A's live loop = %v, want ErrCrossTenant", err)
		}
		finish()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if live := l.live(t); len(live) != 3 {
			t.Fatalf("live = %v, want one per tenant and owner", live)
		}
	})
}
