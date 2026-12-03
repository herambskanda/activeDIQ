package sync

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// JobIncremental is the job kind of one change-feed pass over one AD connection (T-1199, blueprint §14 flow 1).
// Like JobFull it carries the connection and is ModeManagedTx. It loops over the connection's managed domain
// naming contexts and runs Engine.IncrementalCycle for each, one at a time, each under its own platform lease
// (LeaseName), renewed while the cycle works and released when it ends: one reader per naming context, and a
// holder that dies is replaced when its lease expires. A stale cookie is a resync inside the cycle; nothing
// here asks an operator.
const JobIncremental = "sync.incremental"

const (
	// incrementalTimeout bounds one run; a resync of a large domain is the long case.
	incrementalTimeout = 4 * time.Hour
	// incrementalAttempts is small on purpose: the cadence is the retry, and a DC that is down is not
	// hammered by a backoff of its own.
	incrementalAttempts = 2
)

// IncrementalCycler is the engine's feed cycle for one naming context (*Engine.IncrementalCycle, with the
// applier of that context).
type IncrementalCycler interface {
	IncrementalCycle(ctx context.Context, tid tenant.ID, id connection.ID, nc inventory.GUID, lease LeaseFunc) (IncrementalReport, error)
}

func (j *Jobs) registerIncremental() error {
	err := j.reg.Register(jobs.Kind{Name: JobIncremental, Timeout: incrementalTimeout, Mode: jobs.ModeManagedTx,
		ValidateArgs: fullArgs, RunManaged: j.runIncremental})
	if err != nil {
		return fmt.Errorf("sync: registering job kind: %w", err)
	}
	return nil
}

// EnqueueIncremental queues one feed pass of the connection in the caller's tenant transaction. It is
// de-duplicated on the connection while one is queued or running, so a slow pass is never doubled by the
// next tick.
func (j *Jobs) EnqueueIncremental(ctx context.Context, tx store.Tx, tid tenant.ID, id connection.ID) (jobs.Enqueued, error) {
	if j.cfg.Incremental == nil {
		return jobs.Enqueued{}, fmt.Errorf("%w: incremental cycles are not configured", ErrNotConfigured)
	}
	return j.reg.Enqueue(ctx, tx, jobs.Job{Kind: JobIncremental, Tenant: tid, Args: fullJobArgs{Connection: string(id)},
		UniqueKey: string(id), MaxAttempts: incrementalAttempts})
}

func (j *Jobs) runIncremental(ctx context.Context, run jobs.TenantTx, c jobs.Claimed) error {
	if err := fullArgs(c.Args); err != nil {
		return &jobs.Failure{Code: CodeBadArgs, Permanent: true, Err: err}
	}
	var args fullJobArgs
	if err := json.Unmarshal(c.Args, &args); err != nil {
		return &jobs.Failure{Code: CodeBadArgs, Permanent: true, Err: err}
	}
	id := connection.ID(args.Connection)
	log := j.cfg.Log.With("tenant", c.Tenant.String(), "connection", string(id), "job", c.ID, "attempt", c.Attempt)

	managed, err := j.cfg.Domains.ManagedDomains(ctx, c.Tenant, id)
	switch {
	case ctx.Err() != nil:
		return ctx.Err()
	case err != nil:
		return &jobs.Failure{Code: CodeSourceFailed, Err: err}
	}
	var errs []error
	read := 0
	for _, d := range managed {
		if d.Kind != NCDomain {
			continue
		}
		rep, err := j.incrementalNC(ctx, c.Tenant, id, d.NC)
		switch {
		case ctx.Err() != nil:
			return ctx.Err() // the worker is stopping: the claim lapses and is rescued
		case errors.Is(err, ErrLeaseHeld):
			log.Info("sync: incremental: lease held by another node; nothing read", "nc", string(d.NC))
		case err != nil:
			errs = append(errs, err)
		case rep.Completed:
			read++
		}
	}
	if len(errs) == 0 {
		if len(managed) == 0 {
			return &jobs.Failure{Code: codeNoDomainsFound, Permanent: true, Err: ErrNoManagedDomains}
		}
		log.Info("sync: incremental pass finished", "domains", len(managed), "completed", read)
		return nil
	}
	return incrementalFailure(errors.Join(errs...), log)
}

// incrementalNC runs one naming context's cycle under its own lease.
func (j *Jobs) incrementalNC(ctx context.Context, tid tenant.ID, id connection.ID, nc inventory.GUID) (IncrementalReport, error) {
	ls := &leaseSet{db: j.cfg.DB, holder: j.cfg.Holder, ttl: j.cfg.LeaseTTL, held: map[string]jobs.Lease{}, log: j.cfg.Log}
	bctx, cancel := context.WithCancelCause(ctx)
	renewed := make(chan struct{})
	go func() { defer close(renewed); ls.keepAlive(bctx, cancel) }()

	rep, err := j.cycleWithRetry(bctx, tid, id, nc, ls.get)

	cancel(nil)
	<-renewed
	lost := errors.Is(context.Cause(bctx), jobs.ErrLeaseLost) || ls.wasLost()
	ls.releaseAll(ctx)
	if lost && !errors.Is(err, jobs.ErrLeaseLost) {
		err = errors.Join(jobs.ErrLeaseLost, err)
	}
	return rep, err
}

// incrementalFailure maps the joined errors of a pass to one job failure. The fixed code is all that is
// stored; the chain is for logs and errors.Is.
func incrementalFailure(err error, log *slog.Logger) error {
	var refusal *Refusal
	switch {
	case errors.Is(err, jobs.ErrLeaseLost), errors.Is(err, ErrFenced):
		log.Warn("sync: incremental pass aborted: the lease was lost")
		return &jobs.Failure{Code: CodeLeaseLost, Err: err}
	case errors.As(err, &refusal):
		log.Warn("sync: incremental: connection may not be read", "reason", string(refusal.Reason))
		return &jobs.Failure{Code: CodeRefused, Permanent: true, Err: err}
	case errors.Is(err, ErrRefused):
		return &jobs.Failure{Code: CodeRefused, Permanent: true, Err: err}
	case errors.Is(err, ErrNoManagedDomains), errors.Is(err, ErrNotDomainNC):
		return &jobs.Failure{Code: codeNoDomainsFound, Permanent: true, Err: err}
	case errors.Is(err, ErrNotConfigured):
		return &jobs.Failure{Code: CodeNotConfigured, Permanent: true, Err: err}
	case errors.Is(err, ErrPaused):
		return &jobs.Failure{Code: CodePaused, Permanent: true, Err: err}
	case errors.Is(err, ErrRetryable):
		return &jobs.Failure{Code: CodeUnreachable, Err: err}
	case errors.Is(err, ErrSource):
		return &jobs.Failure{Code: CodeSourceFailed, Err: err}
	}
	return &jobs.Failure{Code: CodeCycleFailed, Err: err}
}

const (
	// retryAttempts is how often one naming context's cycle is run in the same job while it fails with a
	// *RetryableError; past it the job fails as unreachable and the platform backoff takes over.
	retryAttempts = 3
	// maxRetryWait caps the connector's back-off advice so a bad value cannot park a worker.
	maxRetryWait = 5 * time.Minute
)

// cycleWithRetry runs IncrementalCycle and runs it again after the advised wait (RetryableError.After, else
// the platform backoff, capped) while it reports a retryable failure. The lease stays held and renewed across
// the wait, so no other node reads the partition meanwhile.
func (j *Jobs) cycleWithRetry(ctx context.Context, tid tenant.ID, id connection.ID, nc inventory.GUID, lease LeaseFunc) (IncrementalReport, error) {
	for attempt := 1; ; attempt++ {
		rep, err := j.cfg.Incremental.IncrementalCycle(ctx, tid, id, nc, lease)
		if err == nil || !errors.Is(err, ErrRetryable) || attempt >= retryAttempts {
			return rep, err
		}
		j.cfg.Log.Info("sync: incremental: the feed is not reachable; retrying", "tenant_id", tid.String(), "connection", string(id), "nc", string(nc), "attempt", attempt)
		if werr := j.cfg.Wait(ctx, retryWait(err, attempt)); werr != nil {
			return rep, errors.Join(err, werr)
		}
	}
}

// retryWait is how long to wait before the next run: the connector's advice, else the platform backoff.
func retryWait(err error, attempt int) time.Duration {
	var re *RetryableError
	d := jobs.Backoff(attempt)
	if errors.As(err, &re) && re.After > 0 {
		d = re.After
	}
	return min(d, maxRetryWait)
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return context.Cause(ctx)
	case <-t.C:
		return nil
	}
}
