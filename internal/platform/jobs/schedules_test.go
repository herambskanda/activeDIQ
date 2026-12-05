package jobs

import (
	"context"
	"errors"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

const (
	sid1 = "11111111-1111-4111-8111-111111111111"
	sid2 = "22222222-2222-4222-8222-222222222222"
)

var t0 = time.Date(2026, 11, 1, 8, 0, 0, 0, time.UTC)

func daily(h int) Schedule { return Schedule{Recurrence: Daily, Zone: "UTC", Hour: h} }

func (e *env) newSchedule(t *testing.T, s *Schedules, id string, sc Schedule) StoredSchedule {
	t.Helper()
	var st StoredSchedule
	err := e.inTenant(t, e.a, func(ctx context.Context, tx store.Tx) (err error) {
		st, err = s.Create(ctx, tx, NewSchedule{ID: id, OwnerKind: "test.owner", OwnerID: "o-" + id[:2], JobKind: "test.work", Args: ref{ID: "r1"}, Schedule: sc})
		return
	})
	if err != nil {
		t.Fatalf("create schedule: %v", err)
	}
	return st
}

func (e *env) get(t *testing.T, s *Schedules, id string) StoredSchedule {
	t.Helper()
	var st StoredSchedule
	if err := e.inTenant(t, e.a, func(ctx context.Context, tx store.Tx) (err error) { st, err = s.Get(ctx, tx, id); return }); err != nil {
		t.Fatalf("get schedule: %v", err)
	}
	return st
}

func (e *env) jobCount(t *testing.T, kind string) string {
	t.Helper()
	got, err := e.d.OwnerStrings(context.Background(), `SELECT count(*)::text FROM public.jobs WHERE kind = $1`, kind)
	if err != nil || len(got) != 1 {
		t.Fatalf("count jobs: %v %v", got, err)
	}
	return got[0]
}

// Acceptance 1: a due schedule enqueues its job under the occurrence's unique key and moves next_run_at
// in the same transaction; ticking again fires nothing.
func TestTickEnqueuesOnceAndAdvances(t *testing.T) {
	each(t, func(t *testing.T, e *env) {
		clock := &manualWallClock{now: t0}
		s := NewSchedules(testRegistry, clock)
		st := e.newSchedule(t, s, sid1, daily(9))
		if want := time.Date(2026, 11, 1, 9, 0, 0, 0, time.UTC); !st.NextRunAt.Equal(want) {
			t.Fatalf("first next_run_at = %v, want %v", st.NextRunAt, want)
		}
		ctx := context.Background()
		if r, err := s.Tick(ctx, e.db, e.a, 10); err != nil || r != (TickResult{}) {
			t.Fatalf("tick before due = %+v, %v", r, err)
		}
		clock.now = time.Date(2026, 11, 1, 9, 0, 5, 0, time.UTC)
		r, err := s.Tick(ctx, e.db, e.a, 10)
		if err != nil || r.Fired != 1 {
			t.Fatalf("tick when due = %+v, %v; want 1 fired", r, err)
		}
		keys, err := e.d.OwnerStrings(ctx, `SELECT unique_key FROM public.jobs WHERE kind = 'test.work'`)
		if err != nil || len(keys) != 1 || keys[0] != "schedule:"+sid1+":2026-11-01T09:00:00Z" {
			t.Fatalf("job unique keys = %v, %v", keys, err)
		}
		got := e.get(t, s, sid1)
		if want := time.Date(2026, 11, 2, 9, 0, 0, 0, time.UTC); !got.NextRunAt.Equal(want) || got.LastFiredAt.IsZero() {
			t.Fatalf("after firing next_run_at = %v last_fired = %v, want %v", got.NextRunAt, got.LastFiredAt, want)
		}
		if r, _ := s.Tick(ctx, e.db, e.a, 10); r.Fired != 0 {
			t.Fatalf("second tick fired %d, want 0", r.Fired)
		}
	})
}

// Acceptance 1 (crash safety): when the enqueue fails the transaction rolls back whole, so the schedule is
// still due and no job exists; when the job for the occurrence already exists, the occurrence is not fired
// twice and next_run_at still advances.
func TestTickIsAtomicAndDeduplicated(t *testing.T) {
	each(t, func(t *testing.T, e *env) {
		clock := &manualWallClock{now: t0}
		s := NewSchedules(testRegistry, clock)
		e.newSchedule(t, s, sid1, daily(9))
		clock.now = time.Date(2026, 11, 1, 9, 1, 0, 0, time.UTC)
		ctx := context.Background()

		// A registry that no longer knows the kind makes the enqueue fail after the row was locked.
		broken := NewSchedules(NewRegistry(), clock)
		if r, err := broken.Tick(ctx, e.db, e.a, 10); err != nil || r.Failed != 1 || r.Fired != 0 {
			t.Fatalf("tick with failing enqueue = %+v, %v; want 1 failed", r, err)
		}
		if n := e.jobCount(t, "test.work"); n != "0" {
			t.Fatalf("%s jobs after a failed enqueue, want 0", n)
		}
		if got := e.get(t, s, sid1); !got.NextRunAt.Equal(time.Date(2026, 11, 1, 9, 0, 0, 0, time.UTC)) {
			t.Fatalf("next_run_at moved to %v although the enqueue failed", got.NextRunAt)
		}

		// The job of the occurrence exists already (a previous firing that committed the job): a duplicate.
		err := e.inTenant(t, e.a, func(ctx context.Context, tx store.Tx) error {
			_, err := testRegistry.Enqueue(ctx, tx, Job{Kind: "test.work", Tenant: e.a, UniqueKey: "schedule:" + sid1 + ":2026-11-01T09:00:00Z"})
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		if r, err := s.Tick(ctx, e.db, e.a, 10); err != nil || r.Duplicates != 1 || r.Fired != 0 {
			t.Fatalf("tick with an existing job = %+v, %v; want 1 duplicate", r, err)
		}
		if n := e.jobCount(t, "test.work"); n != "1" {
			t.Fatalf("%s jobs, want exactly 1", n)
		}
		if got := e.get(t, s, sid1); !got.NextRunAt.After(clock.now) {
			t.Fatalf("next_run_at %v did not advance past now", got.NextRunAt)
		}
	})
}

// Acceptance 2: replacing the recurrence keeps the row and recomputes next_run_at from the new one.
func TestReplaceKeepsIdentityAndRecomputes(t *testing.T) {
	each(t, func(t *testing.T, e *env) {
		clock := &manualWallClock{now: t0}
		s := NewSchedules(testRegistry, clock)
		e.newSchedule(t, s, sid1, daily(9))
		var got StoredSchedule
		err := e.inTenant(t, e.a, func(ctx context.Context, tx store.Tx) (err error) {
			got, err = s.Replace(ctx, tx, sid1, daily(23))
			return
		})
		if err != nil {
			t.Fatal(err)
		}
		if want := time.Date(2026, 11, 1, 23, 0, 0, 0, time.UTC); got.ID != sid1 || !got.NextRunAt.Equal(want) || got.Schedule.Hour != 23 {
			t.Fatalf("replaced = %+v, want same id, next %v, hour 23", got, want)
		}
		var n int
		if err := e.inTenant(t, e.a, func(ctx context.Context, tx store.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM public.job_schedules`).Scan(&n)
		}); err != nil || n != 1 {
			t.Fatalf("schedule rows = %d, %v; want 1", n, err)
		}
		// Unknown id and an invalid recurrence are refused and change nothing.
		err = e.inTenant(t, e.a, func(ctx context.Context, tx store.Tx) error {
			_, err := s.Replace(ctx, tx, sid2, daily(1))
			return err
		})
		if !errors.Is(err, ErrScheduleNotFound) {
			t.Fatalf("replace unknown = %v, want ErrScheduleNotFound", err)
		}
		err = e.inTenant(t, e.a, func(ctx context.Context, tx store.Tx) error {
			_, err := s.Replace(ctx, tx, sid1, Schedule{Recurrence: Hourly, Zone: "UTC", Every: 0})
			return err
		})
		if !errors.Is(err, ErrInvalid) {
			t.Fatalf("replace invalid = %v, want ErrInvalid", err)
		}
		// One owner, one schedule: a second Create for the owner is refused.
		err = e.inTenant(t, e.a, func(ctx context.Context, tx store.Tx) error {
			_, err := s.Create(ctx, tx, NewSchedule{ID: sid2, OwnerKind: "test.owner", OwnerID: "o-" + sid1[:2], JobKind: "test.work", Schedule: daily(1)})
			return err
		})
		if !errors.Is(err, ErrScheduleExists) {
			t.Fatalf("second schedule for one owner = %v, want ErrScheduleExists", err)
		}
	})
}

// Acceptance 3: after downtime across many occurrences exactly one job is enqueued, and next_run_at lands
// after now.
func TestMissedOccurrencesFireOnce(t *testing.T) {
	each(t, func(t *testing.T, e *env) {
		clock := &manualWallClock{now: t0}
		s := NewSchedules(testRegistry, clock)
		e.newSchedule(t, s, sid1, Schedule{Recurrence: Hourly, Zone: "UTC", Every: 1, Start: t0})
		clock.now = t0.Add(30*time.Hour + 10*time.Minute)
		ctx := context.Background()
		if r, err := s.Tick(ctx, e.db, e.a, 10); err != nil || r.Fired != 1 {
			t.Fatalf("tick after downtime = %+v, %v; want 1 fired", r, err)
		}
		if r, _ := s.Tick(ctx, e.db, e.a, 10); r.Fired != 0 {
			t.Fatalf("a second tick fired %d, want 0 (no burst)", r.Fired)
		}
		if n := e.jobCount(t, "test.work"); n != "1" {
			t.Fatalf("%s jobs after 30 missed occurrences, want 1", n)
		}
		if got := e.get(t, s, sid1); !got.NextRunAt.After(clock.now) {
			t.Fatalf("next_run_at %v is not after now %v", got.NextRunAt, clock.now)
		}
	})
}

// A paused schedule does not fire, and resuming does not replay the paused time.
func TestPausedScheduleDoesNotFire(t *testing.T) {
	each(t, func(t *testing.T, e *env) {
		clock := &manualWallClock{now: t0}
		s := NewSchedules(testRegistry, clock)
		e.newSchedule(t, s, sid1, daily(9))
		if err := e.inTenant(t, e.a, func(ctx context.Context, tx store.Tx) error { return s.Pause(ctx, tx, sid1) }); err != nil {
			t.Fatal(err)
		}
		clock.now = t0.Add(48 * time.Hour)
		ctx := context.Background()
		if r, _ := s.Tick(ctx, e.db, e.a, 10); r.Fired != 0 {
			t.Fatalf("paused schedule fired %d", r.Fired)
		}
		if err := e.inTenant(t, e.a, func(ctx context.Context, tx store.Tx) error { return s.Resume(ctx, tx, sid1) }); err != nil {
			t.Fatal(err)
		}
		if r, _ := s.Tick(ctx, e.db, e.a, 10); r.Fired != 0 {
			t.Fatalf("resumed schedule replayed the paused time (%d fired)", r.Fired)
		}
	})
}

// Tenants are isolated: A's tick never sees B's schedule, and B cannot read A's.
func TestSchedulesAreTenantScoped(t *testing.T) {
	each(t, func(t *testing.T, e *env) {
		clock := &manualWallClock{now: t0}
		s := NewSchedules(testRegistry, clock)
		e.newSchedule(t, s, sid1, daily(9))
		err := e.inTenant(t, e.b, func(ctx context.Context, tx store.Tx) error {
			_, err := s.Get(ctx, tx, sid1)
			return err
		})
		if !errors.Is(err, ErrScheduleNotFound) {
			t.Fatalf("B reading A's schedule = %v, want not found", err)
		}
		clock.now = t0.Add(48 * time.Hour)
		if r, _ := s.Tick(context.Background(), e.db, e.b, 10); r.Fired != 0 {
			t.Fatalf("B's tick fired A's schedule")
		}
	})
}

// The worker ticks stored schedules through ScheduleTick under the platform lease.
func TestWorkerTicksSchedules(t *testing.T) {
	each(t, func(t *testing.T, e *env) {
		clock := &manualWallClock{now: t0}
		s := NewSchedules(testRegistry, clock)
		e.newSchedule(t, s, sid1, daily(9))
		clock.now = t0.Add(2 * time.Hour)
		fc := &fakeClock{}
		tick := &ScheduleTick{Schedules: s, Tenants: func(context.Context) ([]tenant.ID, error) { return []tenant.ID{e.a}, nil }}
		w, err := NewWorker(e.db, testRegistry, WorkerConfig{Holder: "node-a", Clock: fc, Schedules: tick, TickEvery: time.Minute, Jitter: func() float64 { return 0 }})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- w.Run(ctx) }()
		deadline := time.Now().Add(10 * time.Second)
		for fc.requested(time.Minute) == 0 && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		fc.fire(time.Minute)
		for e.jobCount(t, "test.work") != "1" && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		cancel()
		<-done
		if n := e.jobCount(t, "test.work"); n != "1" {
			t.Fatalf("%s jobs after a worker tick, want 1", n)
		}
	})
}

// Acceptance 4: the generic primitive imports no report or notify package.
func TestPackageHasNoOwnerSpecificImports(t *testing.T) {
	ents, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, en := range ents {
		if !strings.HasSuffix(en.Name(), ".go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), en.Name(), nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, im := range f.Imports {
			p := strings.Trim(im.Path.Value, `"`)
			if strings.Contains(p, "/modules/reports") || strings.Contains(p, "platform/notify") {
				t.Errorf("%s imports %s", en.Name(), p)
			}
		}
	}
}
