package helpdesk

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/module/jobcontrib"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// jobHelpdeskKeyPurge deletes help desk idempotency keys past their 24 hours (helpdesk.PurgeRequestKeys,
// ENH-09 / T-2147). Without it helpdesk_request_keys grows by a row per technician request, forever.
const (
	jobHelpdeskKeyPurge     = "helpdesk.request_keys.purge"
	purgeInterval           = time.Hour
	helpdeskKeyRetention    = 24 * time.Hour
	codeHelpdeskPurgeFailed = "helpdesk_purge_failed"
	codeHelpdeskBadArgs     = "bad_args"
)

type helpdeskPurge struct {
	reg   *jobs.Registry
	v     *Verifier
	every time.Duration
	now   func() time.Time
}

// purgeJob is the job contribution: the kind, and a seed that queues the install tenant's first run. Like
// the throttle purge it reschedules itself into interval buckets, so a boot on every node leaves one cadence.
func purgeJob(reg *jobs.Registry, v *Verifier, every time.Duration, now func() time.Time) (jobcontrib.Job, *helpdeskPurge, error) {
	if reg == nil || v == nil || every < time.Second || now == nil {
		return jobcontrib.Job{}, nil, errors.New("helpdesk: key purge needs a registry, the verifier and a cadence")
	}
	p := &helpdeskPurge{reg: reg, v: v, every: every, now: now}
	return jobcontrib.Job{
		Kind: jobs.Kind{Name: jobHelpdeskKeyPurge, Timeout: 2 * time.Minute, Mode: jobs.ModeManagedTx,
			ValidateArgs: helpdeskPurgeArgs, RunManaged: p.run},
		Seed: func(ctx context.Context, tx store.Tx, tid tenant.ID) error {
			return p.enqueue(ctx, tx, tid, p.now(), true)
		},
	}, p, nil
}

func helpdeskPurgeArgs(raw jsontext.Value) error {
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

func (p *helpdeskPurge) enqueue(ctx context.Context, tx store.Tx, id tenant.ID, at time.Time, seed bool) error {
	bucket := at.UnixNano() / int64(p.every)
	job := jobs.Job{Kind: jobHelpdeskKeyPurge, Tenant: id, MaxAttempts: 1, UniqueKey: fmt.Sprintf("t%d", bucket)}
	if !seed {
		job.RunAt = time.Unix(0, bucket*int64(p.every))
	}
	_, err := p.reg.Enqueue(ctx, tx, job)
	return err
}

func (p *helpdeskPurge) run(ctx context.Context, run jobs.TenantTx, c jobs.Claimed) error {
	if err := helpdeskPurgeArgs(c.Args); err != nil {
		return &jobs.Failure{Code: codeHelpdeskBadArgs, Permanent: true, Err: err}
	}
	// The successor is queued first, so nothing below can stop the cadence.
	if err := run.Run(ctx, func(ctx context.Context, tx store.Tx) error {
		return p.enqueue(ctx, tx, c.Tenant, p.now().Add(p.every), false)
	}); err != nil {
		return &jobs.Failure{Code: codeHelpdeskPurgeFailed, Err: err}
	}
	n, err := p.v.PurgeRequestKeys(ctx, c.Tenant, p.now().Add(-helpdeskKeyRetention))
	if err != nil {
		return &jobs.Failure{Code: codeHelpdeskPurgeFailed, Err: err}
	}
	if n > 0 {
		slog.Info("helpdesk: purged expired request keys", "tenant", c.Tenant.String(), "deleted", n)
	}
	return nil
}
