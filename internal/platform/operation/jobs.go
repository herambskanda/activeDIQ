package operation

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/store"
)

// planJobTimeout bounds one chunked-plan job; Config.PlanDeadline stays above it.
const planJobTimeout = 10 * time.Minute

// registerJobs registers the job kinds of the persisted path (ADR-0005 rule 6). All are ManagedTx kinds:
// a body never holds a transaction across a directory call. The job is only a driver; the state lives
// in the operation_steps rows, so a lost job is re-driven by the sweeper and a duplicate is harmless.
func (r *Runner) registerJobs(reg *jobs.Registry) error {
	kinds := []jobs.Kind{
		{Name: JobPlan, Timeout: planJobTimeout, Mode: jobs.ModeManagedTx,
			ValidateArgs: func(a jsontext.Value) error { return decodeArgs(a, &planArgs{}) },
			RunManaged: func(ctx context.Context, run jobs.TenantTx, c jobs.Claimed) error {
				var a planArgs
				if err := decodeArgs(c.Args, &a); err != nil {
					return &jobs.Failure{Code: "bad_args", Permanent: true, Err: err}
				}
				return r.PlanChunk(ctx, c.Tenant, run.Run, a)
			}},
		{Name: JobPlanExpire, Timeout: 10 * time.Minute, Mode: jobs.ModeManagedTx,
			ValidateArgs: func(a jsontext.Value) error { return decodeArgs(a, &planExpireArgs{}) },
			RunManaged: func(ctx context.Context, run jobs.TenantTx, c jobs.Claimed) error {
				var a planExpireArgs
				if err := decodeArgs(c.Args, &a); err != nil {
					return &jobs.Failure{Code: "bad_args", Permanent: true, Err: err}
				}
				return r.expirePlan(ctx, c.Tenant, run.Run, a)
			}},
		{Name: JobApply, Timeout: 30 * time.Minute, Mode: jobs.ModeManagedTx,
			ValidateArgs: func(a jsontext.Value) error { return decodeArgs(a, &chunkArgs{}) },
			RunManaged: func(ctx context.Context, run jobs.TenantTx, c jobs.Claimed) error {
				var a chunkArgs
				if err := decodeArgs(c.Args, &a); err != nil {
					return &jobs.Failure{Code: "bad_args", Permanent: true, Err: err}
				}
				return r.RunChunk(ctx, c.Tenant, run.Run, a)
			}},
		{Name: JobVerify, Timeout: 10 * time.Minute, Mode: jobs.ModeManagedTx,
			ValidateArgs: func(a jsontext.Value) error { return decodeArgs(a, &verifyArgs{}) },
			RunManaged: func(ctx context.Context, run jobs.TenantTx, c jobs.Claimed) error {
				var a verifyArgs
				if err := decodeArgs(c.Args, &a); err != nil {
					return &jobs.Failure{Code: "bad_args", Permanent: true, Err: err}
				}
				return r.Verify(ctx, c.Tenant, run.Run, a.Operation)
			}},
		{Name: JobReconcile, Timeout: 10 * time.Minute, Mode: jobs.ModeManagedTx,
			RunManaged: func(ctx context.Context, run jobs.TenantTx, c jobs.Claimed) error {
				_, err := r.Reconcile(ctx, c.Tenant, run.Run, 50)
				return err
			}},
		sweepKind(func(ctx context.Context, run jobs.TenantTx, c jobs.Claimed) error {
			// The successor is queued first, in its own transaction, so a failing sweep never ends the
			// cadence (the managed transaction of Sweep would roll a successor queued inside it back).
			if err := run.Run(ctx, func(ctx context.Context, tx store.Tx) error {
				return enqueueSweep(ctx, r.cfg.Jobs, tx, c.Tenant, r.cfg.Now().Add(r.cfg.SweepEvery), r.cfg.SweepEvery, false)
			}); err != nil {
				return &jobs.Failure{Code: "sweep_reschedule_failed", Err: err}
			}
			return r.Sweep(ctx, c.Tenant, run.Run)
		}),
	}
	for _, k := range kinds {
		if err := reg.Register(k); err != nil {
			return fmt.Errorf("operation: registering job kind: %w", err)
		}
	}
	return nil
}

// decodeArgs decodes typed references and refuses unknown fields: job args never carry values.
func decodeArgs(raw jsontext.Value, into any) error {
	var m map[string]jsontext.Value
	if err := json.Unmarshal(raw, &m); err != nil {
		return errors.New("args are not an object")
	}
	delete(m, "tenant_id") // recorded by Enqueue
	b, _ := json.Marshal(m, json.Deterministic(true))
	if err := json.Unmarshal(b, into, json.RejectUnknownMembers(true)); err != nil {
		return errors.New("args do not match the kind")
	}
	return nil
}
