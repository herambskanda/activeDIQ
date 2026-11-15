package sync

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/platform/jobs"
)

// JobIncremental is the job kind of the change-feed read of one AD connection: Engine.IncrementalCycle for
// each managed domain naming context, under the same per-partition platform leases as sync.full. A cursor with
// no position is primed and read in full by the cycle itself, so this kind is also the first read.
const JobIncremental = "sync.incremental"

const (
	// retryAttempts is how often one naming context's cycle is run again in the same job after a
	// *RetryableError. Past it the job fails (CodeUnreachable) and the platform backoff takes over.
	retryAttempts = 3
	// maxRetryWait caps the connector's back-off advice so a bad value cannot park a worker.
	maxRetryWait = 5 * time.Minute
)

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

// retryWait is how long to wait before run number attempt+1: the connector's advice (RetryableError.After), or
// the platform backoff when it gave none, capped.
func retryWait(err error, attempt int) time.Duration {
	var re *RetryableError
	d := jobs.Backoff(attempt)
	if errors.As(err, &re) && re.After > 0 {
		d = re.After
	}
	return min(d, maxRetryWait)
}

func (j *Jobs) runIncremental(ctx context.Context, run jobs.TenantTx, c jobs.Claimed) error {
	var args fullJobArgs
	if err := fullArgs(c.Args); err != nil {
		return &jobs.Failure{Code: CodeBadArgs, Permanent: true, Err: err}
	}
	if err := json.Unmarshal(c.Args, &args); err != nil {
		return &jobs.Failure{Code: CodeBadArgs, Permanent: true, Err: err}
	}
	id := connection.ID(args.Connection)

	ls := &leaseSet{db: j.cfg.DB, holder: j.cfg.Holder, ttl: j.cfg.LeaseTTL, held: map[string]jobs.Lease{}, log: j.cfg.Log}
	bctx, cancel := context.WithCancelCause(ctx)
	renewed := make(chan struct{})
	go func() { defer close(renewed); ls.keepAlive(bctx, cancel) }()

	rep, err := j.incrementalDomains(bctx, c, id, ls.get)

	cancel(nil)
	<-renewed
	lost := errors.Is(context.Cause(bctx), jobs.ErrLeaseLost) || ls.wasLost()
	ls.releaseAll(ctx)

	return j.outcome(ctx, run, c, id, rep, err, lost)
}

// incrementalDomains runs the cycle of each managed domain NC. A domain that fails does not stop the others;
// the failures are joined.
func (j *Jobs) incrementalDomains(ctx context.Context, c jobs.Claimed, id connection.ID, lease LeaseFunc) (Report, error) {
	var rep Report
	doms, err := j.cfg.Domains.ManagedDomains(ctx, c.Tenant, id)
	if err != nil {
		return rep, fmt.Errorf("%w: managed domains: %w", ErrSource, err)
	}
	var errs []error
	n := 0
	for _, d := range doms {
		if d.Kind != NCDomain {
			continue
		}
		n++
		ir, err := j.cycleWithRetry(ctx, c, id, d, lease)
		dr := DomainReport{NC: d.NC, Completed: ir.Completed}
		if ir.Full != nil {
			dr.Entries = ir.Full.Entries
		}
		rep.Domains = append(rep.Domains, dr)
		if err != nil {
			errs = append(errs, &DomainError{NC: d.NC, Phase: "feed", Err: err})
			if ctx.Err() != nil {
				break
			}
		}
	}
	if n == 0 && len(errs) == 0 {
		return rep, ErrNoManagedDomains
	}
	return rep, errors.Join(errs...)
}

// cycleWithRetry runs IncrementalCycle, and again after the advised wait while it says the failure is
// retryable. The leases stay held and renewed across the wait, so no other node reads the partition meanwhile.
func (j *Jobs) cycleWithRetry(ctx context.Context, c jobs.Claimed, id connection.ID, d Domain, lease LeaseFunc) (IncrementalReport, error) {
	for attempt := 1; ; attempt++ {
		ir, err := j.cfg.Incremental.IncrementalCycle(ctx, c.Tenant, id, d.NC, lease)
		if err == nil || !errors.Is(err, ErrRetryable) || attempt >= retryAttempts {
			return ir, err
		}
		j.cfg.Log.Info("sync: the feed is not reachable; retrying", "connection", string(id), "nc", string(d.NC), "attempt", attempt)
		if werr := j.cfg.Wait(ctx, retryWait(err, attempt)); werr != nil {
			return ir, errors.Join(err, werr)
		}
	}
}
