package opalert

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/notify/delivery"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

const (
	// Purpose names the Renderer of the mail; SourceKind is the Delivery source of an alert row.
	Purpose    = "operation.security_alert"
	SourceKind = "security_alert"

	JobFanOut = "operation.alert.fanout"
	JobWatch  = "operation.alert.watch"

	FanOutInterval = time.Minute
	WatchInterval  = 5 * time.Minute
	// PendingThreshold is how long an alert may wait for its mail to be sent before that is audited.
	PendingThreshold = 15 * time.Minute

	// KindPendingOverTime audits an alert whose mail was not all sent within PendingThreshold.
	KindPendingOverTime audit.Kind = "operation.security_alert_pending_over_threshold"

	CodeFailed  = "security_alert_failed"
	CodeBadArgs = "bad_args"

	batch = 100
)

var by = authority.Chain{Requester: authority.Principal{ID: "operation-security-alert", Kind: authority.System}}

// Owners lists the accounts that hold the tenant-owner role of a tenant.
type Owners interface {
	TenantOwners(ctx context.Context, tx store.Tx, t tenant.ID) ([]string, error)
}

// FanOut hands each recorded alert to delivery, one Delivery per tenant-owner. An alert's delivered_at
// says its Deliveries are queued, not that any mail left: Watch checks that and stamps settled_at once
// every one was sent.
type FanOut struct {
	DB         *store.DB
	Deliveries *delivery.Deliveries
	Owners     Owners
	Audit      audit.Sink
}

// Deliver queues the mail of the tenant's undelivered alerts, oldest first. Each alert is its own
// transaction, so one bad row stops no other. A tenant with no owner keeps its alerts pending.
func (f *FanOut) Deliver(ctx context.Context, t tenant.ID) error {
	var ids []string
	err := f.DB.WithTenant(ctx, t, func(ctx context.Context, tx store.Tx) error {
		var err error
		ids, err = collectIDs(tx.Query(ctx, `SELECT id::text FROM public.security_alerts
WHERE tenant_id = $1::uuid AND delivered_at IS NULL ORDER BY created_at, id LIMIT $2`, t.String(), batch))
		return err
	})
	if err != nil {
		return fmt.Errorf("opalert: listing undelivered alerts: %w", err)
	}
	var first error
	for _, id := range ids {
		err := f.DB.WithTenant(ctx, t, func(ctx context.Context, tx store.Tx) error { return f.deliver(ctx, tx, t, id) })
		if err != nil && first == nil {
			first = fmt.Errorf("opalert: delivering an alert: %w", err)
		}
	}
	return first
}

func (f *FanOut) deliver(ctx context.Context, tx store.Tx, t tenant.ID, id string) error {
	locked, err := collectIDs(tx.Query(ctx, `SELECT id::text FROM public.security_alerts
WHERE tenant_id = $1::uuid AND id = $2::uuid AND delivered_at IS NULL FOR UPDATE SKIP LOCKED`, t.String(), id))
	if err != nil || len(locked) == 0 { // delivered, or another worker has it
		return err
	}
	owners, err := f.Owners.TenantOwners(ctx, tx, t)
	if err != nil || len(owners) == 0 {
		return err
	}
	if err := f.Deliveries.EnqueueEach(ctx, tx, mailOf(id), owners, by); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE public.security_alerts SET delivered_at = now() WHERE tenant_id = $1::uuid AND id = $2::uuid`, t.String(), id)
	return err
}

// mailOf is the Delivery of alert id, before its recipient. It takes the most attempts delivery allows
// (about a day and a half): a repaired relay does not send what was already given up.
func mailOf(id string) delivery.NewDelivery {
	return delivery.NewDelivery{DedupKey: SourceKind + ":" + id, Purpose: Purpose, TemplateVersion: 1, MaxAttempts: 20,
		Variables: map[string]string{"alert": id}, Source: delivery.SourceRef{Kind: SourceKind, ID: id}}
}

// Watch looks at each alert once it is PendingThreshold old: one whose mail was all sent is stamped
// settled_at; any other (no owner, still queued or retrying, given up) is audited, once. It has its own
// cadence so that a stopped fan-out or dispatcher is seen. It returns how many it audited.
func (f *FanOut) Watch(ctx context.Context, t tenant.ID) (int, error) {
	n := 0
	err := f.DB.WithTenant(ctx, t, func(ctx context.Context, tx store.Tx) error {
		ids, err := collectIDs(tx.Query(ctx, `SELECT id::text FROM public.security_alerts
WHERE tenant_id = $1::uuid AND pending_audited_at IS NULL AND settled_at IS NULL AND created_at <= now() - make_interval(secs => $2)
ORDER BY created_at, id LIMIT $3 FOR UPDATE SKIP LOCKED`, t.String(), PendingThreshold.Seconds(), batch))
		if err != nil {
			return err
		}
		for _, id := range ids {
			total, open, givenUp, err := f.Deliveries.SourceCounts(ctx, tx, delivery.SourceRef{Kind: SourceKind, ID: id})
			if err != nil {
				return err
			}
			if settled(total, open, givenUp) {
				if _, err := tx.Exec(ctx, `UPDATE public.security_alerts SET settled_at = now() WHERE tenant_id = $1::uuid AND id = $2::uuid`, t.String(), id); err != nil {
					return err
				}
				continue
			}
			if _, err := tx.Exec(ctx, `UPDATE public.security_alerts SET pending_audited_at = now() WHERE tenant_id = $1::uuid AND id = $2::uuid`, t.String(), id); err != nil {
				return err
			}
			if err := f.Audit.Append(ctx, tx, audit.Event{ID: "operation.alert." + id + ".pending", At: time.Now().UTC(),
				Kind: KindPendingOverTime, Actor: by, Target: authority.TargetRef{GUID: id, Class: SourceKind},
				Component: "operation", Outcome: audit.Failure, Reason: "not delivered within the threshold"}); err != nil {
				return err
			}
			n++
		}
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("opalert: watching undelivered alerts: %w", err)
	}
	return n, nil
}

// settled says an alert's mail is done with: it has Deliveries and the relay accepted every one.
func settled(total, open, givenUp int) bool { return total > 0 && open == 0 && givenUp == 0 }

// collectIDs reads a one-column result of ids.
func collectIDs(rows store.Rows, err error) ([]string, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// Jobs registers and schedules the fan-out and its watch.
type Jobs struct {
	reg    *jobs.Registry
	fanout *FanOut
}

// Register registers both kinds in reg.
func Register(reg *jobs.Registry, f *FanOut) (*Jobs, error) {
	if reg == nil || f == nil {
		return nil, errors.New("opalert: needs a job registry and the fan-out")
	}
	j := &Jobs{reg: reg, fanout: f}
	for _, k := range []string{JobFanOut, JobWatch} {
		if err := reg.Register(jobs.Kind{Name: k, Timeout: 2 * time.Minute, Mode: jobs.ModeManagedTx,
			ValidateArgs: noArgs, RunManaged: j.run}); err != nil {
			return nil, fmt.Errorf("opalert: registering %s: %w", k, err)
		}
	}
	return j, nil
}

// noArgs: the jobs carry no arguments but the tenant, which Enqueue records.
func noArgs(raw jsontext.Value) error {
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

func every(kind string) time.Duration {
	if kind == JobWatch {
		return WatchInterval
	}
	return FanOutInterval
}

// Schedule starts both cadences of tenant id in its transaction; idempotent per interval bucket. It is a
// provision.Initialiser.
func (j *Jobs) Schedule(ctx context.Context, tx store.Tx, id tenant.ID) error {
	for _, k := range []string{JobFanOut, JobWatch} {
		if err := j.enqueue(ctx, tx, k, id, time.Now(), true); err != nil {
			return err
		}
	}
	return nil
}

func (j *Jobs) enqueue(ctx context.Context, tx store.Tx, kind string, id tenant.ID, at time.Time, seed bool) error {
	e := every(kind)
	bucket := at.UnixNano() / int64(e)
	job := jobs.Job{Kind: kind, Tenant: id, MaxAttempts: 1, UniqueKey: fmt.Sprintf("t%d", bucket)}
	if !seed {
		job.RunAt = time.Unix(0, bucket*int64(e))
	}
	_, err := j.reg.Enqueue(ctx, tx, job)
	return err
}

func (j *Jobs) run(ctx context.Context, run jobs.TenantTx, c jobs.Claimed) error {
	if err := noArgs(c.Args); err != nil {
		return &jobs.Failure{Code: CodeBadArgs, Permanent: true, Err: err}
	}
	// The successor is queued first, so nothing below can stop the cadence.
	if err := run.Run(ctx, func(ctx context.Context, tx store.Tx) error {
		return j.enqueue(ctx, tx, c.Kind, c.Tenant, time.Now().Add(every(c.Kind)), false)
	}); err != nil {
		return &jobs.Failure{Code: CodeFailed, Err: err}
	}
	var err error
	if c.Kind == JobWatch {
		var n int
		if n, err = j.fanout.Watch(ctx, c.Tenant); n > 0 {
			slog.Warn("operation: security alerts pending over the threshold", "tenant_id", c.Tenant.String(), "rows", n)
		}
	} else {
		err = j.fanout.Deliver(ctx, c.Tenant)
	}
	if err != nil {
		return &jobs.Failure{Code: CodeFailed, Err: err}
	}
	return nil
}
