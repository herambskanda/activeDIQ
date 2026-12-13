package operation

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// Alert severities and the reasons the kernel raises besides tier0_after_write and plan_expiry_stuck.
const (
	SeverityHigh     = "high"
	SeverityCritical = "critical"

	ReasonPlatformAction = "platform_action"
	ReasonGateError      = "gate_error"
)

// KindOperationGateError audits a resume that the approval gate could not answer.
const KindOperationGateError audit.Kind = "operation.gate_error"

// alertMode is how much of an alert a try of the deciding transaction inserts.
type alertMode int

const (
	alertFull    alertMode = iota // everything
	alertMinimal                  // no findings, no principals: bad content cannot fail it
	alertNone                     // nothing: the record commits without the alert
)

var errAlertInsert = errors.New("operation: recording the security alert failed")

// raiser inserts an alert in the deciding transaction.
type raiser func(ctx context.Context, tx store.Tx, a Alert) error

// alerted runs a deciding transaction that may raise an alert. A failed insert is tried again with a
// minimal row and then with none, so the outcome, the cancel and the audit event still commit; a record
// that requiresAlert fails on the third try instead. A savepoint is not available (platform/store
// refuses it). fn may therefore run three times and must reset whatever it collects.
func (r *Runner) alerted(ctx context.Context, t tenant.ID, tx txFunc, fn func(ctx context.Context, q store.Tx, raise raiser) error) error {
	for mode := alertFull; ; mode++ {
		raise := func(ctx context.Context, q store.Tx, a Alert) error { return r.raise(ctx, q, t, a, mode) }
		err := tx(ctx, func(ctx context.Context, q store.Tx) error { return fn(ctx, q, raise) })
		if mode == alertNone || !errors.Is(err, errAlertInsert) {
			return err
		}
	}
}

func (r *Runner) raise(ctx context.Context, q store.Tx, t tenant.ID, a Alert, mode alertMode) error {
	if r.cfg.Alerts == nil {
		return nil
	}
	if mode == alertNone {
		if requiresAlert(a.Reason) {
			return fmt.Errorf("%w: %s does not commit without it", errAlertInsert, a.Reason)
		}
		return nil
	}
	if mode == alertMinimal {
		a = Alert{Key: a.Key, Severity: a.Severity, Reason: a.Reason, Operation: a.Operation, Step: a.Step, Attempt: a.Attempt}
	}
	if err := r.cfg.Alerts.Alert(ctx, q, t, a); err != nil {
		// The class only: a store error can carry the row's values.
		slog.ErrorContext(ctx, "operation: security alert insert failed", "tenant_id", t.String(), "reason", a.Reason,
			"severity", a.Severity, "operation_id", a.Operation, "minimal", mode == alertMinimal, "sqlstate", store.SQLState(err))
		return fmt.Errorf("%w: %w", errAlertInsert, err)
	}
	return nil
}

// requiresAlert is true for the records that can be tried again: a platform Action is resubmitted, and
// an unrecorded stuck plan is found by the next sweep, which its audit event would otherwise prevent.
func requiresAlert(reason string) bool {
	return reason == ReasonPlatformAction || reason == reasonPlanExpiryStuck
}

// alert raises an alert that no other record is being decided with, in a transaction of its own that
// outlives a cancelled request. It returns nothing: the caller is already refusing.
func (r *Runner) alert(ctx context.Context, t tenant.ID, a Alert) {
	if r.cfg.Alerts == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), recordBudget)
	defer cancel()
	err := r.alerted(ctx, t, r.txFor(t), func(ctx context.Context, q store.Tx, raise raiser) error { return raise(ctx, q, a) })
	if err != nil {
		slog.ErrorContext(ctx, "operation: security alert not recorded", "tenant_id", t.String(), "reason", a.Reason,
			"operation_id", a.Operation, "sqlstate", store.SQLState(err))
	}
}

// alertDetails are the details every alerting audit event carries; the EP-9 forwarder reads them.
func alertDetails(severity, reason string) []audit.Detail {
	return detail("alert_reason", reason, "alert_severity", severity)
}

// hourKey is the dedupe key of an alert raised at most once an hour for the given subject.
func (r *Runner) hourKey(parts string) string {
	return parts + ":" + r.cfg.Now().UTC().Format("2006-01-02T15")
}

// approvalAlert is the alert of a refused approver.
func (r *Runner) approvalAlert(severity, reason, op string, ap Approval) Alert {
	return Alert{Key: r.hourKey(reason + ":" + op + ":" + string(ap.Principal.ID)), Severity: severity, Reason: reason,
		Operation: op, Principal: ap.Principal.ID}
}

// gateAlert is the gate_error alert: one per tenant and hour.
func (r *Runner) gateAlert(t tenant.ID, op string) Alert {
	return Alert{Key: r.hourKey(ReasonGateError + ":" + t.String()), Severity: SeverityHigh, Reason: ReasonGateError, Operation: op}
}

// recordGateError audits and alerts a resume the gate could not answer, in one transaction.
func (r *Runner) recordGateError(ctx context.Context, t tenant.ID, op opRecord) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), recordBudget)
	defer cancel()
	ev := audit.Event{ID: "op-" + op.ID + "-gate_error-" + r.cfg.NewID(), Kind: KindOperationGateError, Actor: op.Chain,
		Key: step.Key{Operation: step.OperationID(op.ID)}, Outcome: audit.Failure, Reason: ReasonGateError, PlanHash: op.PlanHash,
		Details: alertDetails(SeverityHigh, ReasonGateError)}
	return r.alerted(ctx, t, r.txFor(t), func(ctx context.Context, q store.Tx, raise raiser) error {
		if err := r.emit(ctx, q, ev); err != nil {
			return err
		}
		return raise(ctx, q, r.gateAlert(t, op.ID))
	})
}

// platformAlert tells the tenant-owners of the bound tenant that a platform Action ran (ADR-0009 §6),
// inside the transaction that commits it.
func (u *run) platformAlert(ctx context.Context, tx store.Tx, raise raiser) error {
	if !u.d.PlatformAudit {
		return nil
	}
	op := string(u.req.Operation)
	return raise(ctx, tx, Alert{Key: "platform:" + op, Severity: SeverityHigh, Reason: ReasonPlatformAction, Operation: op,
		Principal: u.req.Actor.Requester.ID, Initiator: u.req.Actor})
}
