package closer

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/module/jobcontrib"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// JobKind is the consumer's job, one cadence per tenant.
const JobKind = "workflow.request_close"

const (
	every       = 2 * time.Second
	codeBadArgs = "bad_args"
)

// Cadence schedules the consumer.
type Cadence struct {
	reg *jobs.Registry
	c   *Consumer
}

// Job is the job contribution. Cadence.Schedule seeds another tenant's cadence, idempotently, in that
// tenant's transaction (the gate's OnHeld does it for the first Request).
func Job(reg *jobs.Registry, c *Consumer) (jobcontrib.Job, *Cadence, error) {
	if reg == nil || c == nil || c.DB == nil || c.Events == nil || c.Status == nil || c.Alerts == nil || c.Audit == nil {
		return jobcontrib.Job{}, nil, errors.New("workflow close: the consumer is not wired")
	}
	d := &Cadence{reg: reg, c: c}
	return jobcontrib.Job{
		Kind: jobs.Kind{Name: JobKind, Timeout: time.Minute, Mode: jobs.ModeManagedTx, ValidateArgs: jobArgs, RunManaged: d.run},
		Seed: d.Schedule,
	}, d, nil
}

// Schedule starts the tenant's cadence; a run already queued for this interval is left alone.
func (d *Cadence) Schedule(ctx context.Context, tx store.Tx, t tenant.ID) error {
	return d.enqueue(ctx, tx, t, time.Now(), true)
}

func (d *Cadence) enqueue(ctx context.Context, tx store.Tx, t tenant.ID, at time.Time, seed bool) error {
	bucket := at.UnixNano() / int64(every)
	job := jobs.Job{Kind: JobKind, Tenant: t, MaxAttempts: 1, UniqueKey: fmt.Sprintf("t%d", bucket)}
	if !seed {
		job.RunAt = time.Unix(0, bucket*int64(every))
	}
	_, err := d.reg.Enqueue(ctx, tx, job)
	return err
}

func jobArgs(raw jsontext.Value) error {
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

func (d *Cadence) run(ctx context.Context, run jobs.TenantTx, claimed jobs.Claimed) error {
	if err := jobArgs(claimed.Args); err != nil {
		return &jobs.Failure{Code: codeBadArgs, Permanent: true, Err: err}
	}
	// The successor is queued first, so a failing run never stops the cadence.
	if err := run.Run(ctx, func(ctx context.Context, tx store.Tx) error {
		return d.enqueue(ctx, tx, claimed.Tenant, time.Now().Add(every), false)
	}); err != nil {
		return &jobs.Failure{Code: codeFailed, Err: err}
	}
	if err := d.c.Run(ctx, claimed.Tenant); err != nil {
		return &jobs.Failure{Code: codeFailed, Err: err}
	}
	return nil
}
