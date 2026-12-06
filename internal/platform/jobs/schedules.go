package jobs

// The stored DM-44 schedule and its tick. Schedule (schedule.go) is the pure recurrence value; this file
// is the table that keeps one per owning entity and the tick that fires what is due.
//
// Generic by construction: a row names its owner only as an opaque (OwnerKind, OwnerID) and the job kind
// to enqueue, with typed-reference args. Nothing here knows what a report or a notification is; owner
// rules (per-DC limits, authority, delivery) live with the owner.
//
// The tick's guarantee (DM-44.I2): for each due row, in ONE tenant transaction, it locks the row, asks
// Schedule.Check, enqueues the job under Decision.UniqueKey and stores the new next_run_at. A crash
// leaves both or neither, and a repeated enqueue of the same occurrence is a duplicate, not a second job.
// After downtime Check yields one firing and a Next after now, so there is never a burst.

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// LeaseScheduleTick is the platform lease the worker holds while it ticks, so one node ticks at a time.
const LeaseScheduleTick = "jobs.schedule_tick"

// Schedule store errors.
var (
	// ErrScheduleNotFound: no schedule with that id exists in the transaction's tenant.
	ErrScheduleNotFound = errors.New("jobs: no schedule with that id in this tenant")
	// ErrScheduleExists: the owner (or the id) already has a schedule; Replace changes it in place.
	ErrScheduleExists = errors.New("jobs: the owner already has a schedule")
)

var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// ScheduleState is whether a stored schedule fires.
type ScheduleState string

const (
	SchedActive ScheduleState = "active"
	SchedPaused ScheduleState = "paused"
)

// NewSchedule is what an owner stores.
type NewSchedule struct {
	// ID is the schedule's identity (a lower-case UUID); it never changes, however often the recurrence is.
	ID string
	// OwnerKind and OwnerID name the owning entity; one owner has at most one schedule.
	OwnerKind string
	OwnerID   string
	// JobKind is the registered tenant job kind enqueued at each occurrence, with Args as typed references.
	JobKind  string
	Args     any
	Schedule Schedule
}

// StoredSchedule is a row as read back.
type StoredSchedule struct {
	ID, OwnerKind, OwnerID, JobKind string
	Schedule                        Schedule
	State                           ScheduleState
	NextRunAt                       time.Time
	LastFiredAt                     time.Time // zero until the first firing
}

// Schedules stores schedules and ticks them. Clock is WallClock so tests drive time.
type Schedules struct {
	reg   *Registry
	clock WallClock
}

// NewSchedules returns the store over the registry that validates job kinds. A nil clock is the system clock.
func NewSchedules(reg *Registry, clock WallClock) *Schedules {
	if clock == nil {
		clock = SystemClock{}
	}
	return &Schedules{reg: reg, clock: clock}
}

func checkSchedID(id string) error {
	if !uuidPattern.MatchString(id) {
		return invalid("schedule id %q is not a lower-case UUID", id)
	}
	return nil
}

const insertSchedule = `INSERT INTO public.job_schedules (tenant_id, id, owner_kind, owner_id, job_kind, job_args, schedule, next_run_at)
VALUES (NULLIF(current_setting('app.tenant_id', true), '')::uuid, $1::uuid, $2, $3, $4, $5::jsonb, $6::jsonb, $7)
ON CONFLICT DO NOTHING`

// Create stores a new active schedule in the caller's transaction (so it commits with the owner's own
// row) and sets next_run_at to the first occurrence after now. The job kind must be a registered tenant
// kind and the args acceptable to it; nothing is stored otherwise.
func (s *Schedules) Create(ctx context.Context, tx store.Tx, n NewSchedule) (StoredSchedule, error) {
	if err := checkSchedID(n.ID); err != nil {
		return StoredSchedule{}, err
	}
	if !kindPattern.MatchString(n.OwnerKind) || n.OwnerID == "" || len(n.OwnerID) > 100 {
		return StoredSchedule{}, invalid("owner kind or id is malformed")
	}
	// Validate the kind, its scope and its args exactly as an enqueue would, without enqueueing.
	if _, err := s.checkJob(n.JobKind, n.Args); err != nil {
		return StoredSchedule{}, err
	}
	next, err := n.Schedule.First(s.clock)
	if err != nil {
		return StoredSchedule{}, err
	}
	args, err := encodeScheduleArgs(n.Args)
	if err != nil {
		return StoredSchedule{}, err
	}
	sched, err := json.Marshal(n.Schedule)
	if err != nil {
		return StoredSchedule{}, invalid("schedule cannot be encoded: %v", err)
	}
	tag, err := tx.Exec(ctx, insertSchedule, n.ID, n.OwnerKind, n.OwnerID, n.JobKind, args, string(sched), next)
	if err != nil {
		return StoredSchedule{}, mapErr("create schedule", err)
	}
	if tag.RowsAffected() != 1 {
		return StoredSchedule{}, ErrScheduleExists
	}
	return s.Get(ctx, tx, n.ID)
}

// checkJob runs the registry's kind, scope and args checks for a tenant job.
func (s *Schedules) checkJob(kind string, args any) (Kind, error) {
	// A throwaway tenant id stands in for the real one only to pass the scope check; no SQL runs.
	j := Job{Kind: kind, Tenant: tenant.New(), Args: args}
	k, err := s.reg.check(j)
	if err != nil {
		return Kind{}, err
	}
	enc, err := j.encodeArgs()
	if err != nil {
		return Kind{}, err
	}
	if k.ValidateArgs != nil {
		if err := k.ValidateArgs(jsontext.Value(enc)); err != nil {
			return Kind{}, fmt.Errorf("%w: args of kind %q refused: %w", ErrInvalid, k.Name, err)
		}
	}
	return k, nil
}

// encodeScheduleArgs stores the args without a tenant_id; Enqueue adds the tenant at each firing.
func encodeScheduleArgs(a any) (string, error) {
	obj := map[string]jsontext.Value{}
	if a != nil {
		b, err := json.Marshal(a)
		if err != nil {
			return "", invalid("args cannot be encoded: %v", err)
		}
		if err := json.Unmarshal(b, &obj); err != nil || obj == nil {
			return "", invalid("args must encode as a JSON object")
		}
	}
	delete(obj, "tenant_id")
	b, err := json.Marshal(obj, json.Deterministic(true))
	if err != nil {
		return "", invalid("args cannot be encoded: %v", err)
	}
	if len(b) > MaxArgsBytes-64 { // room for the tenant_id Enqueue adds
		return "", invalid("args are %d bytes; at most %d (arguments are typed references, not data)", len(b), MaxArgsBytes-64)
	}
	return string(b), nil
}

const replaceSchedule = `UPDATE public.job_schedules SET schedule = $2::jsonb, next_run_at = $3, updated_at = now()
WHERE id = $1::uuid`

// Replace swaps the recurrence of an existing schedule in place: the row keeps its id, owner and history
// and no second row is created. next_run_at becomes the first occurrence of the NEW recurrence after now
// (the old next_run_at belongs to the old recurrence, so Check against it would keep the old time).
func (s *Schedules) Replace(ctx context.Context, tx store.Tx, id string, sc Schedule) (StoredSchedule, error) {
	if err := checkSchedID(id); err != nil {
		return StoredSchedule{}, err
	}
	next, err := sc.First(s.clock)
	if err != nil {
		return StoredSchedule{}, err
	}
	b, err := json.Marshal(sc)
	if err != nil {
		return StoredSchedule{}, invalid("schedule cannot be encoded: %v", err)
	}
	tag, err := tx.Exec(ctx, replaceSchedule, id, string(b), next)
	if err != nil {
		return StoredSchedule{}, mapErr("replace schedule", err)
	}
	if tag.RowsAffected() != 1 {
		return StoredSchedule{}, ErrScheduleNotFound
	}
	return s.Get(ctx, tx, id)
}

const setScheduleState = `UPDATE public.job_schedules SET state = $2, next_run_at = $3, updated_at = now() WHERE id = $1::uuid`

// Pause stops a schedule firing; Resume starts it again at the first occurrence after now (a resumed
// schedule does not fire for the time it was paused, DM-44.I2).
func (s *Schedules) Pause(ctx context.Context, tx store.Tx, id string) error {
	cur, err := s.Get(ctx, tx, id)
	if err != nil {
		return err
	}
	return s.setState(ctx, tx, id, SchedPaused, cur.NextRunAt)
}

// Resume: see Pause.
func (s *Schedules) Resume(ctx context.Context, tx store.Tx, id string) error {
	cur, err := s.Get(ctx, tx, id)
	if err != nil {
		return err
	}
	next, err := cur.Schedule.First(s.clock)
	if err != nil {
		return err
	}
	return s.setState(ctx, tx, id, SchedActive, next)
}

func (s *Schedules) setState(ctx context.Context, tx store.Tx, id string, st ScheduleState, next time.Time) error {
	tag, err := tx.Exec(ctx, setScheduleState, id, string(st), next)
	if err != nil {
		return mapErr("set schedule state", err)
	}
	if tag.RowsAffected() != 1 {
		return ErrScheduleNotFound
	}
	return nil
}

// Delete removes a schedule (DM-44: deleted with its owner).
func (s *Schedules) Delete(ctx context.Context, tx store.Tx, id string) error {
	if err := checkSchedID(id); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `DELETE FROM public.job_schedules WHERE id = $1::uuid`, id)
	if err != nil {
		return mapErr("delete schedule", err)
	}
	if tag.RowsAffected() != 1 {
		return ErrScheduleNotFound
	}
	return nil
}

const selectSchedule = `SELECT id::text, owner_kind, owner_id, job_kind, schedule, state, next_run_at, last_fired_at
FROM public.job_schedules WHERE id = $1::uuid`

// Get reads one schedule of the transaction's tenant.
func (s *Schedules) Get(ctx context.Context, tx store.Tx, id string) (StoredSchedule, error) {
	if err := checkSchedID(id); err != nil {
		return StoredSchedule{}, err
	}
	st, err := scanSchedule(tx.QueryRow(ctx, selectSchedule, id))
	if store.IsNoRows(err) {
		return StoredSchedule{}, ErrScheduleNotFound
	}
	if err != nil {
		return StoredSchedule{}, mapErr("read schedule", err)
	}
	return st, nil
}

type rowScanner interface{ Scan(dest ...any) error }

func scanSchedule(r rowScanner) (StoredSchedule, error) {
	var st StoredSchedule
	var raw jsontext.Value
	var state string
	var fired *time.Time
	if err := r.Scan(&st.ID, &st.OwnerKind, &st.OwnerID, &st.JobKind, &raw, &state, &st.NextRunAt, &fired); err != nil {
		return StoredSchedule{}, err
	}
	if err := json.Unmarshal(raw, &st.Schedule); err != nil {
		return StoredSchedule{}, fmt.Errorf("a stored schedule is unreadable: %w", err)
	}
	st.State = ScheduleState(state)
	st.NextRunAt = st.NextRunAt.UTC()
	if fired != nil {
		st.LastFiredAt = fired.UTC()
	}
	return st, nil
}

// TickResult counts what one tick did for a tenant.
type TickResult struct {
	Fired      int // jobs enqueued
	Duplicates int // due occurrences whose job already existed; next_run_at still advanced
	Failed     int // schedules that could not be fired this tick; they stay due and are retried
}

const dueIDs = `SELECT id::text FROM public.job_schedules
WHERE state = 'active' AND next_run_at <= $1 ORDER BY next_run_at, id LIMIT $2`

const lockDue = `SELECT id::text, owner_kind, owner_id, job_kind, schedule, state, next_run_at, last_fired_at,
  job_args
FROM public.job_schedules WHERE id = $1::uuid AND state = 'active' AND next_run_at <= $2 FOR UPDATE SKIP LOCKED`

const advanceSchedule = `UPDATE public.job_schedules SET next_run_at = $2, last_fired_at = $3, updated_at = now() WHERE id = $1::uuid`

// Tick fires up to limit due schedules of one tenant. Each runs in its own transaction, so one schedule
// that cannot fire never blocks the others; its error is logged by id and counted in Failed.
func (s *Schedules) Tick(ctx context.Context, db *store.DB, tid tenant.ID, limit int) (TickResult, error) {
	if limit < 1 || limit > maxBatch {
		return TickResult{}, invalid("tick limit %d is outside 1..%d", limit, maxBatch)
	}
	var ids []string
	err := db.WithTenant(ctx, tid, func(ctx context.Context, tx store.Tx) error {
		ids = nil
		rows, err := tx.Query(ctx, dueIDs, s.clock.Now().UTC(), limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return err
			}
			ids = append(ids, id)
		}
		return rows.Err()
	})
	if err != nil {
		return TickResult{}, mapErr("list due schedules", err)
	}
	var res TickResult
	for _, id := range ids {
		if ctx.Err() != nil {
			return res, ctx.Err()
		}
		fired, dup, err := s.fire(ctx, db, tid, id)
		switch {
		case err != nil:
			res.Failed++
			slog.Error("jobs: a due schedule could not be fired", "tenant_id", tid.String(), "schedule", id, "err", err)
		case dup:
			res.Duplicates++
		case fired:
			res.Fired++
		}
	}
	return res, nil
}

// fire handles one due row in one transaction: lock, Check, enqueue under the occurrence's unique key,
// store the next occurrence. fired is false when another node holds the row or it is no longer due.
func (s *Schedules) fire(ctx context.Context, db *store.DB, tid tenant.ID, id string) (fired, dup bool, err error) {
	err = db.WithTenant(ctx, tid, func(ctx context.Context, tx store.Tx) error {
		fired, dup = false, false
		var st StoredSchedule
		var raw, args jsontext.Value
		var state string
		var last *time.Time
		row := tx.QueryRow(ctx, lockDue, id, s.clock.Now().UTC())
		if err := row.Scan(&st.ID, &st.OwnerKind, &st.OwnerID, &st.JobKind, &raw, &state, &st.NextRunAt, &last, &args); err != nil {
			if store.IsNoRows(err) {
				return nil // another node has it, or it was paused, replaced or fired meanwhile
			}
			return err
		}
		if err := json.Unmarshal(raw, &st.Schedule); err != nil {
			return fmt.Errorf("the stored schedule is unreadable: %w", err)
		}
		d, err := st.Schedule.Check(s.clock, st.NextRunAt)
		if err != nil {
			return err
		}
		if !d.Due {
			return nil
		}
		var a map[string]jsontext.Value
		if err := json.Unmarshal(args, &a); err != nil {
			return fmt.Errorf("the stored job args are unreadable: %w", err)
		}
		res, err := s.reg.Enqueue(ctx, tx, Job{Kind: st.JobKind, Tenant: tid, Args: a, UniqueKey: d.UniqueKey(id)})
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, advanceSchedule, id, d.Next, s.clock.Now().UTC()); err != nil {
			return err
		}
		fired, dup = !res.Duplicate, res.Duplicate
		return nil
	})
	if err != nil {
		return false, false, mapErr("fire schedule", err)
	}
	return fired, dup, nil
}

// ScheduleTick is what the Worker ticks: the Schedules store and the tenants to tick for. Tenants is
// asked on every tick, so a deployment that hosts more than one tenant can grow without a restart; the
// single-install server returns its one tenant.
type ScheduleTick struct {
	Schedules *Schedules
	Tenants   func(ctx context.Context) ([]tenant.ID, error)
}

// Once runs one pass over every tenant; it returns the totals.
func (t ScheduleTick) Once(ctx context.Context, db *store.DB, batch int) (TickResult, error) {
	tids, err := t.Tenants(ctx)
	if err != nil {
		return TickResult{}, fmt.Errorf("jobs: list tenants to tick: %w", err)
	}
	var total TickResult
	for _, tid := range tids {
		r, err := t.Schedules.Tick(ctx, db, tid, batch)
		total.Fired += r.Fired
		total.Duplicates += r.Duplicates
		total.Failed += r.Failed
		if err != nil {
			return total, err
		}
	}
	return total, nil
}
