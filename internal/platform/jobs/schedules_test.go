package jobs

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

func hourly(start time.Time) Schedule {
	return Schedule{Recurrence: Hourly, Zone: "UTC", Start: start, Every: 1}
}

func (e *env) create(t *testing.T, tid tenant.ID, c WallClock, owner string, s Schedule) string {
	t.Helper()
	var id string
	err := e.inTenant(t, tid, func(ctx context.Context, tx store.Tx) error {
		var err error
		id, err = testRegistry.CreateSchedule(ctx, tx, tid, c, NewSchedule{
			Owner: OwnerRef{Kind: "test.owner", ID: owner}, Schedule: s, JobKind: "test.work", JobArgs: ref{ID: owner}})
		return err
	})
	if err != nil {
		t.Fatalf("create schedule: %v", err)
	}
	return id
}

func (e *env) count(t *testing.T, sql string, args ...any) string {
	t.Helper()
	got, err := e.d.OwnerStrings(context.Background(), sql, args...)
	if err != nil || len(got) != 1 {
		t.Fatalf("%s: %v %v", sql, got, err)
	}
	return got[0]
}

// tq runs a one-value query in the tenant's own transaction: schedules are under forced RLS, so even the
// database owner sees none outside a tenant context.
func (e *env) tq(t *testing.T, tid tenant.ID, sql string, args ...any) string {
	t.Helper()
	var out string
	err := e.inTenant(t, tid, func(ctx context.Context, tx store.Tx) error { return tx.QueryRow(ctx, sql, args...).Scan(&out) })
	if err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	return out
}

const jobsOfSchedule = `SELECT count(*)::text FROM public.jobs WHERE kind = 'test.work' AND unique_key LIKE 'schedule:%'`

// Acceptance 1: a due schedule ticked on two nodes at once enqueues exactly one job and advances next_run_at.
func TestTickOnTwoNodesEnqueuesOnce(t *testing.T) {
	each(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		t0 := time.Now().UTC().Truncate(time.Hour).Add(-3 * time.Hour)
		clock := &manualWallClock{now: t0}
		id := e.create(t, e.a, clock, "p1", hourly(t0))
		clock.now = t0.Add(90 * time.Minute) // the first occurrence (t0+1h) is due

		var wg sync.WaitGroup
		results := make([]TickResult, 2)
		for i, h := range []string{"node-a", "node-b"} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				r, err := testRegistry.Tick(ctx, e.db, clock, h, 0)
				if err != nil {
					t.Errorf("tick %s: %v", h, err)
				}
				results[i] = r
			}()
		}
		wg.Wait()
		if got := e.count(t, jobsOfSchedule); got != "1" {
			t.Fatalf("%s jobs enqueued, want 1", got)
		}
		if got := e.tq(t, e.a, `SELECT (next_run_at = $2::timestamptz)::text FROM public.schedules WHERE id = $1::uuid`, id, t0.Add(2*time.Hour)); got != "true" {
			t.Fatalf("next_run_at did not advance to t0+2h")
		}
		if got := e.count(t, `SELECT (args ->> 'schedule_id' = $1 AND args ->> 'tenant_id' = $2 AND args ->> 'id' = 'p1')::text FROM public.jobs WHERE kind = 'test.work'`, id, e.a.String()); got != "true" {
			t.Fatalf("job args do not carry the schedule and tenant")
		}
		// Not due again at the same instant.
		if r, err := testRegistry.Tick(ctx, e.db, clock, "node-a", 0); err != nil || r.Fired != 0 {
			t.Fatalf("second tick = %+v, %v; want nothing fired", r, err)
		}
	})
}

// The lease is not what makes it correct: two ticks that both pass the lease (it lapsed mid-tick) still fire once.
func TestTickTenantRacesFireOnce(t *testing.T) {
	each(t, func(t *testing.T, e *env) {
		t0 := time.Now().UTC().Truncate(time.Hour).Add(-3 * time.Hour)
		clock := &manualWallClock{now: t0}
		e.create(t, e.a, clock, "p1", hourly(t0))
		now := fixedClock(t0.Add(time.Hour + time.Minute))
		var wg sync.WaitGroup
		var mu sync.Mutex
		total := 0
		for range 6 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				f, _, err := testRegistry.tickTenant(context.Background(), e.db, e.a, now, 10)
				if err != nil {
					t.Errorf("tickTenant: %v", err)
				}
				mu.Lock()
				total += f
				mu.Unlock()
			}()
		}
		wg.Wait()
		if total != 1 || e.count(t, jobsOfSchedule) != "1" {
			t.Fatalf("fired %d, jobs %s; want 1 and 1", total, e.count(t, jobsOfSchedule))
		}
	})
}

// Acceptance 2: after downtime across many due times, a restart enqueues one job per schedule.
func TestTickAfterDowntimeFiresOncePerSchedule(t *testing.T) {
	each(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		t0 := time.Now().UTC().Truncate(time.Hour).Add(-48 * time.Hour)
		clock := &manualWallClock{now: t0}
		e.create(t, e.a, clock, "p1", hourly(t0))
		e.create(t, e.a, clock, "p2", Schedule{Recurrence: Daily, Zone: "Europe/Berlin", Hour: 3})
		e.create(t, e.b, clock, "p3", hourly(t0))
		clock.now = t0.Add(40 * time.Hour) // down for 40 hours: 40 hourly occurrences were missed

		r, err := testRegistry.Tick(ctx, e.db, clock, "node-a", 0)
		if err != nil || !r.Ran || r.Fired != 3 || r.Paused != 0 {
			t.Fatalf("tick = %+v, %v; want 3 fired", r, err)
		}
		if got := e.count(t, jobsOfSchedule); got != "3" {
			t.Fatalf("%s jobs, want 3 (one per schedule)", got)
		}
		for _, tid := range []tenant.ID{e.a, e.b} {
			if got := e.tq(t, tid, `SELECT count(*)::text FROM public.schedules WHERE next_run_at <= $1`, clock.now); got != "0" {
				t.Fatalf("%s schedules still due after the tick", got)
			}
			if got := e.tq(t, tid, `SELECT count(*)::text FROM public.schedules WHERE next_run_at > $1::timestamptz + interval '25 hours'`, clock.now); got != "0" {
				t.Fatalf("a next_run_at is not the next occurrence")
			}
		}
		if r, err := testRegistry.Tick(ctx, e.db, clock, "node-a", 0); err != nil || r.Fired != 0 {
			t.Fatalf("tick again = %+v, %v; want nothing", r, err)
		}
	})
}

func TestScheduleLifecycleAndIsolation(t *testing.T) {
	each(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		t0 := time.Now().UTC().Truncate(time.Hour).Add(-5 * time.Hour)
		clock := &manualWallClock{now: t0}
		e.create(t, e.a, clock, "p1", hourly(t0))
		o := OwnerRef{Kind: "test.owner", ID: "p1"}

		// A second schedule for the owner is refused; another tenant's owner is a different row and tenant B cannot see A's.
		err := e.inTenant(t, e.a, func(ctx context.Context, tx store.Tx) error {
			_, err := testRegistry.CreateSchedule(ctx, tx, e.a, clock, NewSchedule{Owner: o, Schedule: hourly(t0), JobKind: "test.work"})
			return err
		})
		if !errors.Is(err, ErrScheduleExists) {
			t.Fatalf("duplicate owner = %v, want ErrScheduleExists", err)
		}
		err = e.inTenant(t, e.b, func(ctx context.Context, tx store.Tx) error { return PauseSchedule(ctx, tx, o) })
		if !errors.Is(err, ErrNoSchedule) {
			t.Fatalf("tenant B pausing A's schedule = %v, want ErrNoSchedule", err)
		}
		// A schedule stored under another tenant is refused by row security.
		err = e.inTenant(t, e.b, func(ctx context.Context, tx store.Tx) error {
			_, err := testRegistry.CreateSchedule(ctx, tx, e.a, clock, NewSchedule{Owner: OwnerRef{Kind: "test.owner", ID: "x"}, Schedule: hourly(t0), JobKind: "test.work"})
			return err
		})
		if err == nil {
			t.Fatal("tenant B stored a schedule for tenant A")
		}

		// A paused schedule does not fire; resuming does not replay the pause.
		if err := e.inTenant(t, e.a, func(ctx context.Context, tx store.Tx) error { return PauseSchedule(ctx, tx, o) }); err != nil {
			t.Fatal(err)
		}
		clock.now = t0.Add(4 * time.Hour)
		if r, err := testRegistry.Tick(ctx, e.db, clock, "n", 0); err != nil || r.Fired != 0 {
			t.Fatalf("tick of a paused schedule = %+v, %v", r, err)
		}
		if err := e.inTenant(t, e.a, func(ctx context.Context, tx store.Tx) error { return ResumeSchedule(ctx, tx, clock, o) }); err != nil {
			t.Fatal(err)
		}
		if r, err := testRegistry.Tick(ctx, e.db, clock, "n", 0); err != nil || r.Fired != 0 {
			t.Fatalf("tick right after resume = %+v, %v; want nothing (next occurrence is in the future)", r, err)
		}
		clock.now = t0.Add(5*time.Hour + time.Minute)
		if r, err := testRegistry.Tick(ctx, e.db, clock, "n", 0); err != nil || r.Fired != 1 {
			t.Fatalf("tick after the next occurrence = %+v, %v; want 1", r, err)
		}
		if err := e.inTenant(t, e.a, func(ctx context.Context, tx store.Tx) error { return DeleteSchedule(ctx, tx, o) }); err != nil {
			t.Fatal(err)
		}
		if got := e.tq(t, e.a, `SELECT count(*)::text FROM public.schedules`); got != "0" {
			t.Fatalf("%s schedules after delete", got)
		}
	})
}

// A stored schedule that cannot fire is paused rather than failing every tick and starving the others.
func TestTickPausesUnfireableSchedule(t *testing.T) {
	each(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		t0 := time.Now().UTC().Truncate(time.Hour).Add(-5 * time.Hour)
		clock := &manualWallClock{now: t0}
		bad := e.create(t, e.a, clock, "bad", hourly(t0))
		e.create(t, e.a, clock, "good", hourly(t0))
		// What a bad migration or a hand edit could leave: a recurrence that cannot be evaluated.
		if got := e.tq(t, e.a, `WITH u AS (UPDATE public.schedules SET recurrence = '{"recurrence":"bogus","time_zone":"UTC"}' WHERE id = $1::uuid RETURNING 1) SELECT count(*)::text FROM u`, bad); got != "1" {
			t.Fatalf("corrupted %s rows", got)
		}
		clock.now = t0.Add(2 * time.Hour)
		r, err := testRegistry.Tick(ctx, e.db, clock, "n", 0)
		if err != nil || r.Fired != 1 || r.Paused != 1 {
			t.Fatalf("tick = %+v, %v; want 1 fired, 1 paused", r, err)
		}
		if got := e.tq(t, e.a, `SELECT state FROM public.schedules WHERE id = $1::uuid`, bad); got != "paused" {
			t.Fatalf("state = %s", got)
		}
	})
}

func TestCreateScheduleRefusals(t *testing.T) {
	each(t, func(t *testing.T, e *env) {
		clock := &manualWallClock{now: time.Now().UTC()}
		for name, in := range map[string]NewSchedule{
			"unknown kind":   {Owner: OwnerRef{Kind: "test.owner", ID: "a"}, Schedule: hourly(clock.now), JobKind: "test.nope"},
			"platform kind":  {Owner: OwnerRef{Kind: "test.owner", ID: "a"}, Schedule: hourly(clock.now), JobKind: "test.platform"},
			"bad owner":      {Owner: OwnerRef{Kind: "Bad Kind", ID: "a"}, Schedule: hourly(clock.now), JobKind: "test.work"},
			"below floor":    {Owner: OwnerRef{Kind: "test.owner", ID: "a"}, Schedule: Schedule{Recurrence: Hourly, Zone: "UTC", Start: clock.now}, JobKind: "test.work"},
			"tenant in args": {Owner: OwnerRef{Kind: "test.owner", ID: "a"}, Schedule: hourly(clock.now), JobKind: "test.work", JobArgs: map[string]string{"tenant_id": e.b.String()}},
		} {
			err := e.inTenant(t, e.a, func(ctx context.Context, tx store.Tx) error {
				_, err := testRegistry.CreateSchedule(ctx, tx, e.a, clock, in)
				return err
			})
			if err == nil {
				t.Errorf("%s: accepted", name)
			}
		}
		if got := e.tq(t, e.a, `SELECT count(*)::text FROM public.schedules`); got != "0" {
			t.Fatalf("%s schedules stored after refusals", got)
		}
	})
}
