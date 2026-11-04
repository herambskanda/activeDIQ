package jobs

// The stored DM-44 schedule and its tick (T-1000, spec reports-2a §8.4, row P4).
//
// A schedule row holds the Schedule value, its owner_ref (a kind and an opaque ID this package never
// interprets), the job a firing enqueues, a state (active or paused) and next_run_at in UTC. The rows are a
// tenant table under RLS; only the owners of schedules (through CreateSchedule, PauseSchedule,
// ResumeSchedule and DeleteSchedule, in their own tenant transaction) and the tick touch them.
//
// Tick is the singleton: it takes the LeaseSchedule platform lease, walks the tenants, and for each tenant
// in that tenant's own transaction locks its due schedules (FOR UPDATE SKIP LOCKED), runs Schedule.Check,
// enqueues the job with Decision.UniqueKey and stores Next, all in that one transaction. Two nodes
// therefore never double-fire: the lease keeps the tick to one node, and the row lock, the unique key and
// the single transaction hold even if a lease lapses mid-tick. After downtime every schedule fires once
// (Check), not once per missed occurrence.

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
	"github.com/skenzeriq/activediq/internal/platform/tablekind"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
	"github.com/skenzeriq/activediq/internal/platform/tenant/provision"
)

var _ = tablekind.Declare(tablekind.Table{
	Name:   "public.schedules",
	Entity: "DM-44",
	Kind:   tablekind.Tenant,
})

// LeaseSchedule is the platform lease of the schedule tick.
const LeaseSchedule = "jobs.schedule"

// Defaults and bounds of Tick.
const (
	DefaultTickBatch = 100
	maxTickBatch     = 1000
	tenantPage       = 100
	maxOwnerRefLen   = 200
	maxScheduleArgs  = 2048
)

// Schedule errors besides those wrapping ErrInvalid.
var (
	// ErrScheduleExists is returned by CreateSchedule when the owner already has a schedule.
	ErrScheduleExists = errors.New("jobs: the owner already has a schedule")
	// ErrNoSchedule is returned when no schedule of this tenant belongs to the owner.
	ErrNoSchedule = errors.New("jobs: no schedule for that owner in this tenant")
)

var ownerIDPattern = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,200}$`)

// OwnerRef is the opaque typed reference to the entity that owns a schedule (an automation policy, a
// report schedule, a cleanup policy). Kind is a lower-case name such as "reports.schedule".
type OwnerRef struct {
	Kind string
	ID   string
}

func (o OwnerRef) validate() error {
	if !kindPattern.MatchString(o.Kind) || !ownerIDPattern.MatchString(o.ID) {
		return invalid("owner ref needs a kind of lower-case letters, digits, '_' and '.', and an id of 1..%d letters, digits and ._:-", maxOwnerRefLen)
	}
	return nil
}

// NewSchedule is a schedule to store.
type NewSchedule struct {
	Owner    OwnerRef
	Schedule Schedule
	// JobKind is the registered tenant job kind a firing enqueues. JobArgs are its typed-reference args
	// (an object without tenant_id, schedule_id or scheduled_for: the tick adds the last two).
	JobKind string
	JobArgs any
}

const insertSchedule = `INSERT INTO public.schedules (tenant_id, owner_kind, owner_id, recurrence, job_kind, job_args, next_run_at)
VALUES ($1::uuid, $2, $3, $4::jsonb, $5, $6::jsonb, $7)
ON CONFLICT (tenant_id, owner_kind, owner_id) DO NOTHING
RETURNING id::text`

// CreateSchedule stores an active schedule for the tenant of tx, whose first next_run_at is the first
// occurrence after the clock's now. The schedule and the job kind are validated before any SQL runs.
func (r *Registry) CreateSchedule(ctx context.Context, tx store.Tx, tid tenant.ID, c WallClock, in NewSchedule) (string, error) {
	if tid.IsZero() {
		return "", invalid("a schedule belongs to a tenant")
	}
	if err := in.Owner.validate(); err != nil {
		return "", err
	}
	if _, err := r.check(Job{Kind: in.JobKind, Tenant: tid}); err != nil {
		return "", err
	}
	if err := in.Schedule.Validate(); err != nil {
		return "", err
	}
	args, err := scheduleArgs(in.JobArgs)
	if err != nil {
		return "", err
	}
	rec, err := json.Marshal(in.Schedule)
	if err != nil {
		return "", invalid("schedule cannot be encoded: %v", err)
	}
	next, err := in.Schedule.First(c)
	if err != nil {
		return "", err
	}
	var id string
	err = tx.QueryRow(ctx, insertSchedule, tid.String(), in.Owner.Kind, in.Owner.ID, string(rec), in.JobKind, args, next.UTC()).Scan(&id)
	switch {
	case err == nil:
		return id, nil
	case store.IsNoRows(err):
		return "", ErrScheduleExists
	}
	return "", mapErr("create schedule", err)
}

func scheduleArgs(a any) (string, error) {
	obj := map[string]jsontext.Value{}
	if a != nil {
		b, err := json.Marshal(a)
		if err != nil {
			return "", invalid("job args cannot be encoded: %v", err)
		}
		if err := json.Unmarshal(b, &obj); err != nil || obj == nil {
			return "", invalid("job args must encode as a JSON object")
		}
	}
	for _, k := range []string{"tenant_id", "schedule_id", "scheduled_for"} {
		if _, ok := obj[k]; ok {
			return "", invalid("job args may not name %q: the tick sets it", k)
		}
	}
	b, err := json.Marshal(obj, json.Deterministic(true))
	if err != nil {
		return "", invalid("job args cannot be encoded: %v", err)
	}
	if len(b) > maxScheduleArgs {
		return "", invalid("job args are %d bytes; at most %d", len(b), maxScheduleArgs)
	}
	return string(b), nil
}

const pauseSchedule = `UPDATE public.schedules SET state = 'paused', updated_at = now() WHERE owner_kind = $1 AND owner_id = $2`

// PauseSchedule stops the owner's schedule from firing. Pausing a paused schedule is a no-op.
func PauseSchedule(ctx context.Context, tx store.Tx, o OwnerRef) error {
	if err := o.validate(); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, pauseSchedule, o.Kind, o.ID)
	return oneSchedule("pause schedule", tag, err)
}

const resumeSchedule = `UPDATE public.schedules SET state = 'active', next_run_at = $3, updated_at = now() WHERE owner_kind = $1 AND owner_id = $2 AND state = 'paused'`
const scheduleOf = `SELECT recurrence::text, state FROM public.schedules WHERE owner_kind = $1 AND owner_id = $2 FOR UPDATE`

// ResumeSchedule makes a paused schedule active again, with next_run_at the first occurrence after now
// (the downtime of a pause is not replayed). Resuming an active schedule is a no-op.
func ResumeSchedule(ctx context.Context, tx store.Tx, c WallClock, o OwnerRef) error {
	if err := o.validate(); err != nil {
		return err
	}
	var rec, state string
	if err := tx.QueryRow(ctx, scheduleOf, o.Kind, o.ID).Scan(&rec, &state); err != nil {
		if store.IsNoRows(err) {
			return ErrNoSchedule
		}
		return mapErr("read schedule", err)
	}
	if state == "active" {
		return nil
	}
	var s Schedule
	if err := json.Unmarshal([]byte(rec), &s); err != nil {
		return invalid("the stored schedule cannot be read")
	}
	next, err := s.First(c)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, resumeSchedule, o.Kind, o.ID, next.UTC())
	if err != nil {
		return mapErr("resume schedule", err)
	}
	return nil
}

const deleteSchedule = `DELETE FROM public.schedules WHERE owner_kind = $1 AND owner_id = $2`

// DeleteSchedule removes the owner's schedule (it is deleted with its owner).
func DeleteSchedule(ctx context.Context, tx store.Tx, o OwnerRef) error {
	if err := o.validate(); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, deleteSchedule, o.Kind, o.ID)
	return oneSchedule("delete schedule", tag, err)
}

func oneSchedule(op string, tag interface{ RowsAffected() int64 }, err error) error {
	if err != nil {
		return mapErr(op, err)
	}
	if tag.RowsAffected() != 1 {
		return ErrNoSchedule
	}
	return nil
}

// TickResult says what one Tick did.
type TickResult struct {
	// Ran is false when another node holds the lease.
	Ran bool
	// Fired is the number of jobs enqueued (a firing whose job already existed counts too).
	Fired int
	// Paused is the number of schedules paused because they cannot be evaluated or name a job kind that is
	// not registered; each is logged by ID. They stay paused until their owner fixes and resumes them.
	Paused int
}

type fixedClock time.Time

func (f fixedClock) Now() time.Time { return time.Time(f) }

const dueSchedules = `SELECT id::text, owner_kind, owner_id, recurrence::text, job_kind, job_args::text, next_run_at
FROM public.schedules WHERE state = 'active' AND next_run_at <= $1
ORDER BY next_run_at, id LIMIT $2 FOR UPDATE SKIP LOCKED`
const advanceSchedule = `UPDATE public.schedules SET next_run_at = $2, last_fired_at = now(), updated_at = now() WHERE id = $1::uuid`
const parkSchedule = `UPDATE public.schedules SET state = 'paused', updated_at = now() WHERE id = $1::uuid`

// Tick fires what is due. It runs only while holding the LeaseSchedule lease for holder, so one node ticks
// cluster-wide; ran is false when another node has it. batch bounds the schedules fired per tenant per
// tick (0 means DefaultTickBatch): the rest are still due and fire on the next tick.
func (r *Registry) Tick(ctx context.Context, db *store.DB, c WallClock, holder string, batch int) (TickResult, error) {
	if batch == 0 {
		batch = DefaultTickBatch
	}
	if batch < 0 || batch > maxTickBatch {
		return TickResult{}, invalid("tick batch %d is outside 1..%d", batch, maxTickBatch)
	}
	l, ok, err := AcquireLease(ctx, db, LeaseSchedule, holder, maintenanceTTL)
	if err != nil || !ok {
		return TickResult{}, err
	}
	// One instant for the whole tick, so the due test and the decisions agree.
	now := fixedClock(c.Now())
	res := TickResult{Ran: true}
	err = r.tickTenants(ctx, db, &l, now, holder, batch, &res)
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if rerr := ReleaseLease(rctx, db, l); rerr != nil && !errors.Is(rerr, ErrLeaseLost) && err == nil {
		err = rerr
	}
	return res, err
}

func (r *Registry) tickTenants(ctx context.Context, db *store.DB, l *Lease, now fixedClock, holder string, batch int, res *TickResult) error {
	var after tenant.ID
	for {
		page, err := provision.ListTenants(ctx, db, after, tenantPage)
		if err != nil {
			return err
		}
		for _, tid := range page {
			// A lapsed lease means another node may be ticking: stop (the row locks keep it safe anyway).
			nl, err := RenewLease(ctx, db, *l, maintenanceTTL)
			if err != nil {
				return err
			}
			*l = nl
			fired, paused, err := r.tickTenant(ctx, db, tid, now, batch)
			res.Fired += fired
			res.Paused += paused
			if err != nil {
				return fmt.Errorf("jobs: schedule tick: %w", err)
			}
		}
		if len(page) < tenantPage {
			return nil
		}
		after = page[len(page)-1]
	}
}

// tickTenant fires one tenant's due schedules in one transaction: the enqueue and the new next_run_at
// commit together or not at all.
func (r *Registry) tickTenant(ctx context.Context, db *store.DB, tid tenant.ID, now fixedClock, batch int) (fired, paused int, err error) {
	err = db.WithTenant(ctx, tid, func(ctx context.Context, tx store.Tx) error {
		fired, paused = 0, 0 // the transaction may be retried
		type row struct {
			id, ownerKind, ownerID, rec, jobKind, args string
			next                                       time.Time
		}
		var due []row
		rows, err := tx.Query(ctx, dueSchedules, time.Time(now).UTC(), batch)
		if err != nil {
			return mapErr("read due schedules", err)
		}
		for rows.Next() {
			var x row
			if err := rows.Scan(&x.id, &x.ownerKind, &x.ownerID, &x.rec, &x.jobKind, &x.args, &x.next); err != nil {
				rows.Close()
				return mapErr("read due schedules", err)
			}
			due = append(due, x)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return mapErr("read due schedules", err)
		}
		for _, x := range due {
			var s Schedule
			var d Decision
			cerr := json.Unmarshal([]byte(x.rec), &s)
			if cerr == nil {
				d, cerr = s.Check(now, x.next)
			}
			var j Job
			if cerr == nil && d.Due {
				j, cerr = scheduledJob(tid, x.id, x.jobKind, x.args, d)
				if cerr == nil {
					_, cerr = r.check(j)
				}
			}
			if cerr != nil {
				// Permanent: it would be due, and fail, on every tick, and starve the schedules behind it.
				if err := parkRow(ctx, tx, x.id, x.ownerKind); err != nil {
					return err
				}
				paused++
				continue
			}
			if !d.Due {
				continue
			}
			if _, err := r.Enqueue(ctx, tx, j); err != nil {
				if !errors.Is(err, ErrInvalid) { // refused before any SQL: the stored job can never be enqueued
					return err
				}
				if err := parkRow(ctx, tx, x.id, x.ownerKind); err != nil {
					return err
				}
				paused++
				continue
			}
			if _, err := tx.Exec(ctx, advanceSchedule, x.id, d.Next.UTC()); err != nil {
				return mapErr("advance schedule", err)
			}
			fired++
		}
		return nil
	})
	return fired, paused, err
}

func parkRow(ctx context.Context, tx store.Tx, id, ownerKind string) error {
	slog.Warn("jobs: schedule cannot fire and was paused", "schedule_id", id, "owner_kind", ownerKind)
	if _, err := tx.Exec(ctx, parkSchedule, id); err != nil {
		return mapErr("pause schedule", err)
	}
	return nil
}

func scheduledJob(tid tenant.ID, id, kind, args string, d Decision) (Job, error) {
	obj := map[string]jsontext.Value{}
	if err := json.Unmarshal([]byte(args), &obj); err != nil {
		return Job{}, invalid("stored job args cannot be read")
	}
	obj["schedule_id"], _ = json.Marshal(id)
	obj["scheduled_for"], _ = json.Marshal(d.ScheduledFor.UTC().Format(time.RFC3339))
	return Job{Kind: kind, Tenant: tid, Args: obj, UniqueKey: d.UniqueKey(id)}, nil
}
