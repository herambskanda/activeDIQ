package operation

import (
	"context"
	"crypto/sha256"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// DefaultSweepEvery is the cadence of operation.sweep: the bucket of its self-rescheduling chain.
const DefaultSweepEvery = time.Minute

// sweepScheduleOwner names the hourly DM-44 schedule that restarts a dead sweep chain (owner_kind, owner_id).
const (
	sweepScheduleOwnerKind = "operation"
	sweepScheduleOwnerID   = "sweep"
)

// errNoBody is the body of a kind registered by RegisterKindNames: that registry only validates names
// and arguments, and runs nothing.
var errNoBody = errors.New("operation: this registry holds job names only and runs nothing")

// sweepArgs accepts the empty object: a sweep job carries no value (the tenant is recorded by Enqueue).
func sweepArgs(raw jsontext.Value) error {
	var m map[string]jsontext.Value
	if err := json.Unmarshal(raw, &m); err != nil {
		return errors.New("args are not an object")
	}
	delete(m, "tenant_id")
	if len(m) != 0 {
		return errors.New("args do not match the kind")
	}
	return nil
}

// sweepKind is the one definition of the operation.sweep kind: the Runner registers it with its body,
// RegisterKindNames with none, so the two cannot drift.
func sweepKind(body jobs.ManagedBody) jobs.Kind {
	return jobs.Kind{Name: JobSweep, Timeout: 10 * time.Minute, Mode: jobs.ModeManagedTx,
		ValidateArgs: sweepArgs, RunManaged: body}
}

// planExpireKind is the one definition of operation.planexpire, as sweepKind is of operation.sweep.
func planExpireKind(body jobs.ManagedBody) jobs.Kind {
	return jobs.Kind{Name: JobPlanExpire, Timeout: 10 * time.Minute, Mode: jobs.ModeManagedTx,
		ValidateArgs: func(a jsontext.Value) error { return decodeArgs(a, &planExpireArgs{}) }, RunManaged: body}
}

// RegisterKindNames registers the names and argument validators of operation.sweep, which SeedSweep
// enqueues, and of operation.planexpire, which the sweep queues, with no body. The offline provisioning command has no Runner and no job worker; it builds this registry so
// SeedSweep can validate and enqueue exactly as the server does. Never hand it to a worker.
func RegisterKindNames(reg *jobs.Registry) error {
	noBody := func(context.Context, jobs.TenantTx, jobs.Claimed) error { return errNoBody }
	for _, k := range []jobs.Kind{sweepKind(noBody), planExpireKind(noBody)} {
		if err := reg.Register(k); err != nil {
			return fmt.Errorf("operation: registering job names: %w", err)
		}
	}
	return nil
}

// enqueueSweep queues the sweep job for the interval bucket containing at. A seed runs now (the bucket
// key is the dedupe, so a boot on every node leaves one cadence); a successor runs at the bucket's start.
func enqueueSweep(ctx context.Context, reg *jobs.Registry, tx store.Tx, t tenant.ID, at time.Time, every time.Duration, seed bool) error {
	bucket := at.UnixNano() / int64(every)
	job := jobs.Job{Kind: JobSweep, Tenant: t, MaxAttempts: 1, UniqueKey: fmt.Sprintf("t%d", bucket)}
	if !seed {
		job.RunAt = time.Unix(0, bucket*int64(every))
	}
	if _, err := reg.Enqueue(ctx, tx, job); err != nil {
		return fmt.Errorf("operation: queueing the sweep: %w", err)
	}
	return nil
}

// sweepScheduleID is the fixed id of a tenant's hourly sweep schedule: a lower-case UUID derived from the
// tenant, so seeding twice (boot, provisioning, several nodes) finds the one row.
func sweepScheduleID(t tenant.ID) string {
	h := sha256.Sum256([]byte("operation.sweep.schedule/" + t.String()))
	h[6] = h[6]&0x0f | 0x50 // version 5 layout, as a name-derived id
	h[8] = h[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", h[0:4], h[4:6], h[6:8], h[8:10], h[10:16])
}

// SeedSweep makes the tenant's sweep run: it queues the first bucket of the self-rescheduling chain and
// creates the hourly schedule that restarts the chain if a failure ever ends it (a managed run that
// fails past its attempts is discarded and its successor is already queued; the schedule is the second
// line). Idempotent: the bucket key and the schedule id are fixed, so every call after the first is a
// no-op. It is the body of a provision.Initialiser (new tenants and every tenant at boot) and takes the
// registry that validates the kind: the server's, or the names-only one of RegisterKindNames.
func SeedSweep(ctx context.Context, reg *jobs.Registry, tx store.Tx, t tenant.ID, now time.Time, every time.Duration) error {
	if reg == nil || every < time.Second {
		return fmt.Errorf("%w: seeding the sweep needs a registry and a cadence", ErrInvalid)
	}
	if err := enqueueSweep(ctx, reg, tx, t, now, every, true); err != nil {
		return err
	}
	_, err := jobs.NewSchedules(reg, nil).Create(ctx, tx, jobs.NewSchedule{
		ID: sweepScheduleID(t), OwnerKind: sweepScheduleOwnerKind, OwnerID: sweepScheduleOwnerID, JobKind: JobSweep,
		Schedule: jobs.Schedule{Recurrence: jobs.Hourly, Zone: "UTC", Every: 1, Start: now.UTC().Truncate(time.Hour)},
	})
	if err != nil && !errors.Is(err, jobs.ErrScheduleExists) {
		return fmt.Errorf("operation: scheduling the sweep restart: %w", err)
	}
	return nil
}
