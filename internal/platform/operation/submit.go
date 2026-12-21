package operation

import (
	"context"
	crand "crypto/rand"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/secret"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// Pinner pins one writable DC per naming context for the whole operation (rule 5). previous is the pin
// of an earlier plan of the same operation; the Pinner keeps it while that DC is healthy.
type Pinner interface {
	Pin(ctx context.Context, connection string, nc authority.NamingContextID, previous string) (DCPin, error)
}

// CredentialSource names the DM-11 credential row a connection is bound to (an ID, never material).
// Directory-write step events carry it as credential_id so the chain alone joins an event to a DC log.
type CredentialSource interface {
	CredentialOf(ctx context.Context, t tenant.ID, connection string) (string, error)
}

// FallbackPinner is an optional Pinner capability: a writable DC other than exclude (matched by host,
// case-insensitively, and by DSA GUID), for the server's Tier-0 re-read when the pinned DC cannot answer
// (ADR-0005 rule 7). A Pinner without it has no fallback, and an unanswered re-read counts as tier0.
type FallbackPinner interface {
	PinOther(ctx context.Context, connection string, nc authority.NamingContextID, exclude DCPin) (DCPin, error)
}

// SitePinner is an optional Pinner capability (ADM-133): Pin with a site preference. Writable DCs of the
// first site are tried first, then the next; a DC of no listed site is still pinned when none of the
// listed sites has a healthy DC. The preference never overrides previous (rule 5: a re-plan keeps a healthy
// pin) and never makes the pin fail.
type SitePinner interface {
	PinPreferring(ctx context.Context, connection string, nc authority.NamingContextID, previous string, sites []string) (DCPin, error)
}

// SiteHints supplies the AD sites to try first for the requester's operations (ADM-133). It is a hint
// read from the requester's assignments. An error fails the plan rather than silently ignoring the setting.
type SiteHints interface {
	PreferredSites(ctx context.Context, chain authority.Chain) ([]string, error)
}

// DCPin is one pinned DC: its host and its DSA GUID (the NTDS Settings objectGUID in canonical form).
type DCPin struct {
	Host    string
	DSAGUID string
}

// validDSAGUID reports whether g is a canonical 8-4-4-4-12 hex GUID that is not the nil GUID. A pin that
// fails this is never persisted: the connector could read an all-zero GUID as "no pin" (rule 5).
func validDSAGUID(g string) bool {
	if len(g) != 36 {
		return false
	}
	nonZero := false
	for i := 0; i < len(g); i++ {
		c := g[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
			continue
		}
		switch {
		case c >= '1' && c <= '9', c >= 'a' && c <= 'f', c >= 'A' && c <= 'F':
			nonZero = true
		case c == '0':
		default:
			return false
		}
	}
	return nonZero
}

// ErrGate is returned when the registered gate errored or did not answer: the operation stays planned
// and is never allowed (rule 8).
var ErrGate = errors.New("operation: gate did not allow")

// Submission is what SubmitDirectory returns.
type Submission struct {
	Operation step.OperationID
	State     OperationState
	PlanHash  string
	Hold      HoldReason
	Items     int
	Planned   int
	Skipped   int
	Blocked   int
	// Duplicate is true when the idempotency key matched an earlier submission, which is returned.
	Duplicate bool
}

// planPlan is the outcome of Plan for persistence.
type planItem struct {
	sp      StepPlan
	blocked string // reason when refused at Plan
	skipped bool
}

// SubmitDirectory runs the front half of a Directory Action's life: Plan, authorise every target,
// persist the operation, route it through the kernel holds and the gate, and, when allowed, queue
// its chunk jobs in the same transaction as approved -> queued (rule 6). Nothing is written to a
// directory here; the chunk jobs (RunChunk) do that.
func (r *Runner) SubmitDirectory(ctx context.Context, req Request) (Submission, error) {
	if err := req.Actor.Validate(); err != nil || req.Tenant.IsZero() {
		return Submission{}, fmt.Errorf("%w: request needs a tenant and a requester", ErrInvalid)
	}
	act, ok := r.cfg.Registry.Lookup(req.Action)
	if !ok {
		return Submission{}, fmt.Errorf("%w: %q", ErrUnknown, req.Action)
	}
	d := act.Describe()
	if d.Target == TargetStore {
		return Submission{}, fmt.Errorf("%w: %q is a Store action; use RunStore", ErrTarget, d.ID)
	}
	if d.Target == TargetComposite { // until M2c-F0 S8 authorises per member
		return Submission{}, fmt.Errorf("%w: %q is a composite; it is submitted with per-member authority, M2c-F0 S8", ErrTarget, d.ID)
	}
	if r.cfg.Facts == nil {
		// Fail closed: without a Facts port the gate would read empty Facts (Tier0=false) and authorise on RBAC alone.
		return Submission{}, fmt.Errorf("%w: %q targets %s but the runner has no Facts port", ErrInvalid, d.ID, d.Target)
	}
	if req.Origin == "" {
		req.Origin = OriginAPI
	}
	if !validOrigins[req.Origin] {
		return Submission{}, fmt.Errorf("%w: unknown origin", ErrInvalid)
	}
	if req.Operation == "" {
		req.Operation = step.OperationID(newUUID())
	}
	if (len(req.Secrets) > 0) != d.SecretInput {
		return Submission{}, fmt.Errorf("%w: secrets supplied do not match the action's SecretInput", ErrInvalid)
	}
	// Fail closed: a keyed submit stores a keyed fingerprint of its input (idempotency_fp), and an Action
	// with a secret input seals it; neither may run without the tenant data key source.
	if (req.IdempotencyKey != "" || d.SecretInput) && r.cfg.Keys == nil {
		return Submission{}, fmt.Errorf("%w: no key source wired for a keyed or secret-input submit", ErrInvalid)
	}
	u := &run{r: r, req: req, act: act, d: d, eventID: r.cfg.NewID()}
	if !req.FreshStepUp && canStepUp(req.Actor) && d.NeedsStepUp(req.Input) {
		// An interactive human who has not stepped up is refused; a token or automation is held (rule 8).
		return Submission{}, u.recordFailure(ctx, u.denied("step_up_required", ErrStepUpRequired))
	}
	opID := string(req.Operation)
	// Idempotency first (P4): a retry of a submit that already succeeded is answered from the stored
	// operation, with no Addressed, preauth, pin or directory read, so a retry after a successful delete
	// or move survives the sync and a DC outage. The INSERT below keeps ON CONFLICT for the race.
	hit, err := r.idempotentHit(ctx, req)
	if err != nil {
		return Submission{}, err
	}
	if hit != nil {
		return Submission{Operation: step.OperationID(hit.ID), State: hit.State, PlanHash: hit.PlanHash, Hold: hit.Hold, Duplicate: true}, nil
	}
	// Name the objects, decide scope from the inventory, pin one DC per naming context, then verify the
	// recorded ones live on that pin (P4). The row is born with the pin, so a crash after the INSERT keeps
	// it (P2 "Recorded"); Plan reads on it and evaluateItems never moves it.
	pre := opForPreauth(req.Tenant, req.Actor, d.ID)
	refs, err := r.addressedRefs(ctx, act, req.Input)
	if err != nil {
		return Submission{}, err
	}
	rs, err := r.preauthScope(ctx, pre, d, refs)
	if err != nil {
		return Submission{}, u.auditPreauthRefusal(ctx, err)
	}
	seed, err := r.firstPin(ctx, req.Tenant, d, req.Actor, pinNeedsOf(d, rs))
	if err != nil {
		return Submission{}, err
	}
	if err := r.preauthLive(ctx, pre, d, seed, rs); err != nil {
		return Submission{}, u.auditPreauthRefusal(ctx, err)
	}
	row := directoryOpRow{Tenant: req.Tenant, ID: opID, Action: d.ID, Version: d.Version, Origin: req.Origin, Actor: req.Actor,
		MaxObjects: req.MaxObjects, StepUpFresh: req.FreshStepUp, IdempotencyKey: req.IdempotencyKey, UndoOf: req.UndoOf,
		UndoNeededApproval: req.UndoNeededApproval, LinkRef: req.LinkRef, RetryOf: req.RetryOf, Seed: seed}
	if !d.SecretInput {
		row.Input = req.Input
	}

	// Draft -> planning, in one transaction. A repeated idempotency key returns the first operation.
	var dup *opRecord
	err = r.cfg.DB.WithTenant(ctx, req.Tenant, func(ctx context.Context, tx store.Tx) error {
		created, err := r.insertDirectoryOp(ctx, tx, row)
		if err != nil || created {
			return err
		}
		var existing string
		if err := tx.QueryRow(ctx, `SELECT id::text FROM public.operations WHERE tenant_id = $1::uuid AND requester_id = $2 AND idempotency_key = $3`,
			req.Tenant.String(), string(req.Actor.Requester.ID), req.IdempotencyKey).Scan(&existing); err != nil {
			return fmt.Errorf("operation: reading earlier submission: %w", err)
		}
		rec, err := loadOp(ctx, tx, req.Tenant, existing, false)
		if err != nil {
			return err
		}
		dup = &rec
		return nil
	})
	if err != nil {
		return Submission{}, err
	}
	if req.IdempotencyKey != "" {
		r.purgeIdemFpOnSubmit(ctx, req.Tenant)
	}
	if dup != nil {
		return Submission{Operation: step.OperationID(dup.ID), State: dup.State, PlanHash: dup.PlanHash, Hold: dup.Hold, Duplicate: true}, nil
	}
	pctx, cancel := context.WithTimeout(ctx, r.cfg.PlanTimeout)
	defer cancel()
	sub, err := r.planAndRoute(ctx, pctx, req.Tenant, opID, req.Input, req.Secrets, req.SecretTTL)
	if err != nil {
		return sub, err
	}
	return sub, nil
}

// idempotentHit is the operation an earlier submit with the same Idempotency-Key and requester created, or
// nil. A hit older than 24 hours is answered exactly as the ON CONFLICT branch answers it (the key row is
// permanent): the original operation. It reads the database only.
func (r *Runner) idempotentHit(ctx context.Context, req Request) (*opRecord, error) {
	if req.IdempotencyKey == "" {
		return nil, nil
	}
	var hit *opRecord
	err := r.cfg.DB.WithTenant(ctx, req.Tenant, func(ctx context.Context, tx store.Tx) error {
		var id string
		err := tx.QueryRow(ctx, `SELECT id::text FROM public.operations WHERE tenant_id = $1::uuid AND requester_id = $2 AND idempotency_key = $3`,
			req.Tenant.String(), string(req.Actor.Requester.ID), req.IdempotencyKey).Scan(&id)
		if store.IsNoRows(err) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("operation: reading earlier submission: %w", err)
		}
		rec, err := loadOp(ctx, tx, req.Tenant, id, false)
		if err != nil {
			return err
		}
		hit = &rec
		return nil
	})
	return hit, err
}

func nonNilPrincipals(p []authority.Principal) []authority.Principal {
	if p == nil {
		return []authority.Principal{}
	}
	return p
}

// planAndRoute plans operation opID (state planning), persists the plan and routes it. Plan and the
// per-target checks run on pctx, the caller's planning budget (Config.PlanTimeout); recording the plan or
// its failure does not, so a plan cut by its budget still ends plan_failed.
func (r *Runner) planAndRoute(ctx, pctx context.Context, t tenant.ID, opID string, input Input, secrets map[int]secret.Secret, ttl time.Duration) (Submission, error) {
	var op opRecord
	err := r.cfg.DB.WithTenant(ctx, t, func(ctx context.Context, tx store.Tx) (err error) {
		op, err = loadOp(ctx, tx, t, opID, false)
		return err
	})
	if err != nil {
		return Submission{}, err
	}
	act, ok := r.cfg.Registry.Lookup(op.Action)
	if !ok {
		return Submission{}, fmt.Errorf("%w: %q", ErrUnknown, op.Action)
	}
	d := act.Describe()
	if cp, ok := act.(ChunkPlanner); ok && !d.SecretInput && len(secrets) == 0 {
		n, err := cp.PlanItems(input)
		if err != nil {
			return r.failPlan(ctx, t, op, err)
		}
		if n > op.ChunkSize {
			if op.LinkRef != "" {
				// A resubmission is planned inline: its Request is created by the same call.
				return r.failPlan(ctx, t, op, ErrLinkedTooLarge)
			}
			return r.startChunkedPlan(ctx, t, op, n)
		}
	}
	u := &run{r: r, req: Request{Tenant: t, Actor: op.Chain, Action: op.Action, Operation: step.OperationID(opID)}, act: act, d: d, eventID: r.cfg.NewID()}

	pin := r.pinFromOp(op, d) // the operation's persisted pins: chosen before Plan, never by it
	var steps []StepPlan
	perr := r.cfg.DB.WithTenant(pctx, t, func(ctx context.Context, tx store.Tx) error {
		if _, err := tx.Exec(ctx, "SET TRANSACTION READ ONLY"); err != nil {
			return fmt.Errorf("plan transaction: %w", err)
		}
		var err error
		steps, err = act.Plan(pin.PlanCtx(ctx), PlanContext{Tx: tx, Facts: pin, Pins: pin.Pins(), Tenant: t, Actor: op.Chain, Templates: r.templateGate(op.Chain, t)}, input)
		return err
	})
	if perr == nil && op.RetryOf != "" {
		steps, perr = r.retryFilter(ctx, t, op, steps)
	}
	if perr == nil {
		perr = u.checkPlan(steps)
	}
	if perr != nil {
		return r.failPlan(ctx, t, op, perr)
	}
	items, _, _, err := r.evaluateItems(pctx, t, op, act, d, steps, pin)
	if err == nil {
		// A budget that ran out mid-way leaves items blocked facts_unavailable: never persist that half plan.
		err = pctx.Err()
	}
	if err != nil {
		return r.failPlan(ctx, t, op, err)
	}
	hash := u.planHash
	var sub Submission
	wctx, done := recordCtx(ctx)
	defer done()
	err = r.cfg.DB.WithTenant(wctx, t, func(ctx context.Context, tx store.Tx) error {
		cur, err := loadOp(ctx, tx, t, opID, true)
		if err != nil {
			return err
		}
		if cur.State != OpPlanning || cur.Revision != op.Revision {
			return ErrConflict // cancelled or re-planned meanwhile: the plan does not land (rule 6)
		}
		sub, err = r.persistPlan(ctx, tx, t, cur, d, items, pin, hash, secrets, ttl)
		return err
	})
	if err != nil {
		return Submission{}, err
	}
	if sub.State != OpPlanned {
		return sub, nil
	}
	routed, err := r.route(ctx, t, opID)
	routed.Items, routed.Planned, routed.Skipped, routed.Blocked = sub.Items, sub.Planned, sub.Skipped, sub.Blocked
	return routed, err
}

// evaluateItems turns planned steps into plan items: it authorises every target on the operation's pin
// (rules 5 and 7). It takes a fixed Pinned and never calls the Pinner, so a quiet re-pin is not
// expressible (ADR-0005 amendment M2b-F4K P3); a naming context the handle does not hold is blocked
// no_pin. It returns the pins and DSA pins it was given, which persistPlan persists. It writes nothing.
func (r *Runner) evaluateItems(ctx context.Context, t tenant.ID, op opRecord, act Action, d Descriptor, steps []StepPlan, pin Pinned) ([]planItem, authority.Pins, authority.DSAPins, error) {
	items := make([]planItem, len(steps))
	for i, sp := range steps {
		items[i] = planItem{sp: sp, skipped: len(sp.Diff) == 0 && !sp.KindOnly}
		if items[i].skipped {
			continue
		}
		if d.Target == TargetAD && (sp.Target.NC == "" || pin.Host(sp.Target.NC) == "") {
			items[i].blocked = "no_pin" // an AD target without a pinned naming context is never read or written unpinned
			continue
		}
		if reason := r.authoriseTarget(ctx, t, op.Chain, d.Permission, sp.Target, pin); reason != "" {
			items[i].blocked = reason
		}
		if aa, ok := act.(AlsoAuthorizer); ok && items[i].blocked == "" {
			for _, x := range aa.AlsoAuthorize(sp) {
				if x.NC == "" || pin.Host(x.NC) == "" {
					items[i].blocked = "no_pin" // an extra target in a partition with no pin is never read unpinned
					break
				}
				if reason := r.authoriseTarget(ctx, t, op.Chain, d.Permission, x, pin); reason != "" {
					items[i].blocked = reason
					break
				}
			}
		}
	}
	return items, pin.Pins(), pin.DSAs(), nil
}

// failPlan records planning -> plan_failed with the failure event, and returns cause.
func (r *Runner) failPlan(ctx context.Context, t tenant.ID, op opRecord, cause error) (Submission, error) {
	wctx, done := recordCtx(ctx)
	defer done()
	err := r.cfg.DB.WithTenant(wctx, t, func(ctx context.Context, tx store.Tx) error {
		return r.failPlanIn(ctx, tx, t, op, cause)
	})
	if err != nil {
		return Submission{}, err
	}
	return Submission{Operation: step.OperationID(op.ID), State: OpPlanFailed}, fmt.Errorf("plan_failed: %w", cause)
}

// failPlanIn is failPlan in the caller's transaction. It is ErrConflict when the operation is no longer
// planning at op's revision.
func (r *Runner) failPlanIn(ctx context.Context, tx store.Tx, t tenant.ID, op opRecord, cause error) error {
	cur, err := loadOp(ctx, tx, t, op.ID, true)
	if err != nil {
		return err
	}
	if cur.State != OpPlanning || cur.Revision != op.Revision {
		return ErrConflict // cancelled or re-planned meanwhile: a late failure does not land (rule 6)
	}
	if err := clearPlanningDeadline(ctx, tx, t, op.ID); err != nil {
		return err
	}
	if err := setOperationState(ctx, tx, t, op.ID, OpPlanning, OpPlanFailed); err != nil {
		return err
	}
	if err := deleteOperationSecrets(ctx, tx, t, op.ID); err != nil {
		return err
	}
	outcome, reason, tgt := audit.Failure, "plan_failed", authority.TargetRef{}
	var pr *PlanRefusal
	var pf *preauthRefusal
	if errors.As(cause, &pf) { // a re-plan whose requester lost scope: a denied attempt, as at submit
		outcome, reason, tgt = audit.Denied, reasonPreauthRefused, pf.Ref
	} else if errors.As(cause, &pr) && pr.valid() { // a typed refusal is a denied attempt carrying the Action's code
		outcome, reason, tgt = audit.Denied, pr.Code, pr.Target
	} else if errors.Is(cause, ErrPlanDeadline) {
		reason = reasonPlanDeadline
	}
	return r.emit(ctx, tx, audit.Event{ID: "op-" + op.ID + "-plan-failed", Kind: KindOperationCompleted, Actor: op.Chain,
		Key: step.Key{Operation: step.OperationID(op.ID)}, Target: tgt, Outcome: outcome, Reason: reason, Details: detail("result", reason)})
}

// planRefusal classifies a plan where no item was planned and at least one was blocked. When every
// blocked item was refused by authorisation (tier0, denied) the operation is a refused privilege
// attempt: outcome denied, with the block reason (the common one, else "denied") and the first
// refused target. When the refusals carry different reasons no single target is named: each refused
// item then reaches the audit trail through its own operation.refused event with its own reason. Any technical block (facts_unavailable, no_pin, anything else) keeps it a failure
// with reason plan_failed, so a SIEM rule can tell a refusal from an outage.
func planRefusal(items []planItem) (audit.Outcome, string, authority.TargetRef) {
	var f refusalFold
	for _, it := range items {
		f.add(it.blocked, it.sp.Target)
	}
	return f.result()
}

// refusalFold is planRefusal's rule applied one blocked item at a time, so a chunked plan can classify
// without holding every item.
type refusalFold struct {
	reason    string
	tgt       authority.TargetRef
	technical bool
}

func (f *refusalFold) add(blocked string, target authority.TargetRef) {
	switch {
	case blocked == "" || f.technical:
	case blocked != blockTier0 && blocked != blockDenied:
		f.technical = true
	case f.reason == "":
		f.reason, f.tgt = blocked, target
	case f.reason != blocked:
		f.reason, f.tgt = blockDenied, authority.TargetRef{}
	}
}

func (f *refusalFold) result() (audit.Outcome, string, authority.TargetRef) {
	if f.technical || f.reason == "" {
		return audit.Failure, "plan_failed", authority.TargetRef{}
	}
	return audit.Denied, f.reason, f.tgt
}

// Block reasons that are authorisation refusals, as opposed to technical ones.
const (
	blockTier0  = "tier0"
	blockDenied = "denied"
)

// authoriseTarget authorises the initiator chain over live facts read on the pin, and returns a block
// reason, or "".
func (r *Runner) authoriseTarget(ctx context.Context, tn tenant.ID, chain authority.Chain, perm authz.Permission, t authority.TargetRef, pin Pinned) string {
	q := r.cfg.Authz.FactsQuery(chain, perm, t)
	if r.cfg.Facts == nil {
		return "facts_unavailable"
	}
	q.Target = t
	f, err := pin.Facts(ctx, q)
	if err != nil {
		return "facts_unavailable"
	}
	if f.Tier0 {
		return blockTier0
	}
	// The authorizer has no pins parameter: it reads the pin from the ctx (backing-object guard).
	if err := r.recheck(pin.StepCtx(ctx), tn, chain, perm, t, f); err != nil {
		return blockDenied
	}
	return ""
}

// persistPlan replaces the operation's items and steps with the plan and moves planning -> planned,
// no_change or plan_failed. A re-plan with an unchanged hash keeps the approval; a changed hash
// clears it (DM-65.I1).
func (r *Runner) persistPlan(ctx context.Context, tx store.Tx, t tenant.ID, cur opRecord, d Descriptor, items []planItem, pin Pinned, hash string, secrets map[int]secret.Secret, ttl time.Duration) (Submission, error) {
	opID := cur.ID
	sub := Submission{Operation: step.OperationID(opID), PlanHash: hash, Items: len(items)}
	// The approval binds the hash and the set of items blocked at plan: a re-plan that unblocks (or
	// blocks) an item changes what would run, so it clears the approval.
	var priorBlocked []int
	rowsB, err := tx.Query(ctx, `SELECT item_no FROM public.operation_items
WHERE tenant_id = $1::uuid AND operation_id = $2::uuid AND state = 'blocked' ORDER BY item_no`, t.String(), opID)
	if err != nil {
		return sub, fmt.Errorf("operation: reading prior blocked items: %w", err)
	}
	for rowsB.Next() {
		var n int
		if err := rowsB.Scan(&n); err != nil {
			rowsB.Close()
			return sub, err
		}
		priorBlocked = append(priorBlocked, n)
	}
	rowsB.Close()
	if err := rowsB.Err(); err != nil {
		return sub, err
	}
	var nowBlocked []int
	for i, it := range items {
		if it.blocked != "" {
			nowBlocked = append(nowBlocked, i)
		}
	}
	if _, err := tx.Exec(ctx, `DELETE FROM public.operation_steps WHERE tenant_id = $1::uuid AND operation_id = $2::uuid`, t.String(), opID); err != nil {
		return sub, err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM public.operation_items WHERE tenant_id = $1::uuid AND operation_id = $2::uuid`, t.String(), opID); err != nil {
		return sub, err
	}
	counts, err := r.insertItems(ctx, tx, t, opID, 0, items, pin.Pins(), secrets, ttl)
	if err != nil {
		return sub, err
	}
	sub.Planned, sub.Skipped, sub.Blocked = counts.planned, counts.skipped, counts.blocked
	next, result := nextPlanState(sub.Planned, sub.Blocked)
	pinsJSON, dsasJSON := pinColumns(pin)
	keep := cur.ApprovedHash == hash && slices.Equal(priorBlocked, nowBlocked)
	if _, err := tx.Exec(ctx, `UPDATE public.operations SET plan_hash = $3, pins = $4::jsonb, dsa_guids = $7::jsonb,
  plan_valid_until = now() + CASE WHEN $5 THEN interval '1 hour' ELSE interval '24 hours' END,
  approved_by = CASE WHEN $6 THEN approved_by END, approved_plan_hash = CASE WHEN $6 THEN approved_plan_hash END,
  approved_at = CASE WHEN $6 THEN approved_at END, pin_exact = $8, planning_deadline = NULL
WHERE tenant_id = $1::uuid AND id = $2::uuid`, t.String(), opID, hash, pinsJSON, d.Target != TargetStore, keep, dsasJSON, pin.Exact()); err != nil {
		return sub, fmt.Errorf("operation: recording plan: %w", err)
	}
	if err := setOperationState(ctx, tx, t, opID, OpPlanning, next); err != nil {
		return sub, err
	}
	sub.State = next
	// Every item refused by authorisation is an audited denied attempt, whatever else the plan holds
	// (the block reason on operation_items is mutable and outside the hash chain). The one target the
	// operation.completed denied event already names is not repeated.
	covered := authority.TargetRef{}
	if result == "plan_failed" {
		if o, _, tgt := planRefusal(items); o == audit.Denied {
			covered = tgt
		}
	}
	if err := r.emitRefused(ctx, tx, cur, 0, items, hash, covered); err != nil {
		return sub, err
	}
	if result != "" {
		out, reason, tgt := audit.Success, result, authority.TargetRef{}
		if result == "plan_failed" {
			out, reason, tgt = planRefusal(items)
		}
		if err := r.completePlan(ctx, tx, t, cur, hash, result, out, reason, tgt, sub.Blocked, sub.Skipped); err != nil {
			return sub, err
		}
	}
	return sub, nil
}

// nextPlanState is the state a plan with these counts moves to, and the result it completes with when
// it does not go on to routing.
func nextPlanState(planned, blocked int) (OperationState, string) {
	switch {
	case planned == 0 && blocked > 0:
		return OpPlanFailed, "plan_failed"
	case planned == 0:
		return OpNoChange, "no_change"
	}
	return OpPlanned, ""
}

// completePlan finishes a plan that will not run (no_change, plan_failed): it deletes the operation's
// secrets and writes the operation.completed event.
func (r *Runner) completePlan(ctx context.Context, tx store.Tx, t tenant.ID, cur opRecord, hash, result string, out audit.Outcome, reason string, tgt authority.TargetRef, blocked, skipped int) error {
	if err := deleteOperationSecrets(ctx, tx, t, cur.ID); err != nil {
		return err
	}
	return r.emit(ctx, tx, audit.Event{ID: "op-" + cur.ID + "-" + result, Kind: KindOperationCompleted, Actor: cur.Chain,
		Key: step.Key{Operation: step.OperationID(cur.ID)}, Target: tgt, Outcome: out, Reason: reason, PlanHash: hash,
		Details: detail("blocked", blocked, "result", result, "skipped", skipped)})
}

// itemCounts is what insertItems wrote, by outcome.
type itemCounts struct{ planned, skipped, blocked int }

// insertItems inserts the items and steps of one plan or plan chunk, numbering them from first, and
// sets each item's state. The caller's transaction commits them with whatever records them as planned.
func (r *Runner) insertItems(ctx context.Context, tx store.Tx, t tenant.ID, opID string, first int, items []planItem, pins authority.Pins, secrets map[int]secret.Secret, ttl time.Duration) (itemCounts, error) {
	var c itemCounts
	for k, it := range items {
		i := first + k
		target, _ := json.Marshal(it.sp.Target, json.Deterministic(true))
		if _, err := tx.Exec(ctx, `INSERT INTO public.operation_items (tenant_id, operation_id, item_no, state, phase, target)
VALUES ($1::uuid, $2::uuid, $3, 'pending', $4, $5::jsonb)`, t.String(), opID, i, it.sp.Phase, string(target)); err != nil {
			return c, fmt.Errorf("operation: inserting item: %w", err)
		}
		switch {
		case it.blocked != "":
			c.blocked++
			if err := setItemState(ctx, tx, t, opID, i, ItemPending, ItemBlocked, it.blocked); err != nil {
				return c, err
			}
		case it.skipped:
			c.skipped++
			if err := setItemState(ctx, tx, t, opID, i, ItemPending, ItemSkipped, ""); err != nil {
				return c, err
			}
		default:
			c.planned++
			plan, err := json.Marshal(it.sp, json.Deterministic(true))
			if err != nil {
				return c, fmt.Errorf("%w: plan does not encode", ErrInvalid)
			}
			dg := stepDigest(it.sp)
			if _, err := tx.Exec(ctx, `INSERT INTO public.operation_steps (tenant_id, operation_id, item_no, step_no, state, plan, digest,
  connection_id, dc_host, naming_context, credential)
VALUES ($1::uuid, $2::uuid, $3, 0, 'planned', $4::jsonb, $5, $6, $7, $8, $9)`, t.String(), opID, i, string(plan), dg[:],
				it.sp.Target.Connection, pins[it.sp.Target.NC], string(it.sp.Target.NC), it.sp.Credential); err != nil {
				return c, fmt.Errorf("operation: inserting step: %w", err)
			}
			if sec, ok := secrets[i]; ok {
				if err := r.putSecret(ctx, tx, t, step.Key{Operation: step.OperationID(opID), Item: i}, sec, ttl); err != nil {
					return c, err
				}
			}
			if err := setItemState(ctx, tx, t, opID, i, ItemPending, ItemPlanned, ""); err != nil {
				return c, err
			}
		}
	}
	return c, nil
}

// emitRefused records one operation.refused event for each item of a plan or chunk that authorisation
// refused, numbering from first. The block reason on operation_items is mutable and outside the hash
// chain, so the audit event is the record.
func (r *Runner) emitRefused(ctx context.Context, tx store.Tx, cur opRecord, first int, items []planItem, hash string, covered authority.TargetRef) error {
	opID := cur.ID
	for k, it := range items {
		i := first + k
		if it.blocked != blockTier0 && it.blocked != blockDenied {
			continue
		}
		if covered.GUID != "" && it.sp.Target == covered {
			covered = authority.TargetRef{} // only the first refused item is the named one
			continue
		}
		if err := r.emit(ctx, tx, audit.Event{ID: fmt.Sprintf("op-%s-refused-%d-%d", opID, cur.Revision, i), Kind: KindOperationRefused,
			Actor: cur.Chain, Key: step.Key{Operation: step.OperationID(opID), Item: i}, Target: it.sp.Target,
			Outcome: audit.Denied, Reason: it.blocked, PlanHash: hash, Details: detail("phase", "plan")}); err != nil {
			return err
		}
	}
	return nil
}

type stepRow struct {
	Item, Step int
	State      StepState
	Plan       StepPlan
}

func loadSteps(ctx context.Context, tx store.Tx, t tenant.ID, op string) ([]stepRow, error) {
	rows, err := tx.Query(ctx, `SELECT item_no, step_no, state, plan FROM public.operation_steps
WHERE tenant_id = $1::uuid AND operation_id = $2::uuid ORDER BY item_no, step_no`, t.String(), op)
	if err != nil {
		return nil, fmt.Errorf("operation: reading steps: %w", err)
	}
	defer rows.Close()
	var out []stepRow
	for rows.Next() {
		var sr stepRow
		var st string
		var plan []byte
		if err := rows.Scan(&sr.Item, &sr.Step, &st, &plan); err != nil {
			return nil, err
		}
		sr.State = StepState(st)
		if err := json.Unmarshal(plan, &sr.Plan); err != nil {
			return nil, fmt.Errorf("operation: corrupt plan: %w", err)
		}
		out = append(out, sr)
	}
	return out, rows.Err()
}

// route applies the kernel holds and the gate to a planned operation (rule 8) and, when the result is
// approved, queues it.
func (r *Runner) route(ctx context.Context, t tenant.ID, opID string) (Submission, error) {
	var op opRecord
	var sum stepSummary
	err := r.cfg.DB.WithTenant(ctx, t, func(ctx context.Context, tx store.Tx) (err error) {
		if op, err = loadOp(ctx, tx, t, opID, false); err != nil {
			return err
		}
		sum, err = summariseSteps(ctx, tx, t, opID)
		return err
	})
	if err != nil {
		return Submission{}, err
	}
	sub := Submission{Operation: step.OperationID(opID), State: op.State, PlanHash: op.PlanHash, Hold: op.Hold}
	if op.State != OpPlanned {
		return sub, nil
	}
	act, _ := r.cfg.Registry.Lookup(op.Action)
	d := act.Describe()
	irrev := false
	if r.cfg.Settings != nil {
		if irrev, err = r.cfg.Settings.ApprovalForIrreversible(ctx); err != nil {
			return sub, fmt.Errorf("%w: reading tenant settings: %w", ErrGate, err)
		}
	}
	hold := kernelHold(holdInput{d: d, input: Input(op.Input), req: Request{Actor: op.Chain, Origin: op.Origin, MaxObjects: op.MaxObjects,
		FreshStepUp: op.StepUpFresh, UndoNeededApproval: op.Hold == HoldUndoNeededAppr, LinkRef: op.LinkRef}, items: sum.Items,
		worst: sum.Worst, irrevSetting: irrev})
	route, gerr := r.cfg.Gate.Route(ctx, PlanSummary{Action: d, Steps: sum.Sample, Items: sum.Items, StepsTruncated: sum.Truncated, PlanHash: op.PlanHash,
		Irreversible: sum.Worst == Irreversible, HoldReason: hold, Origin: op.Origin, Requester: op.Chain.Requester, LinkRef: op.LinkRef,
		Tenant: t, Operation: opID, Chain: op.Chain, Plan: storedItems{db: r.cfg.DB, t: t, op: opID}})
	if gerr != nil || (route.Kind != RouteAllow && route.Kind != RouteHold && route.Kind != RouteDeny) {
		return sub, errors.Join(ErrGate, gerr, r.recordGateError(ctx, t, op))
	}
	approved := op.ApprovedBy != "" && op.ApprovedHash == op.PlanHash
	route = keepHeld(op, route, approved)
	err = r.cfg.DB.WithTenant(ctx, t, func(ctx context.Context, tx store.Tx) error {
		cur, err := loadOp(ctx, tx, t, opID, true)
		if err != nil {
			return err
		}
		if cur.State != OpPlanned || cur.Revision != op.Revision || cur.PlanHash != op.PlanHash {
			return ErrConflict
		}
		ev := func(kind audit.Kind, out audit.Outcome, reason string, dt ...any) audit.Event {
			// The revision is in the id: a re-plan that holds again with the same hash is a second event.
			return audit.Event{ID: fmt.Sprintf("op-%s-%s-%s-r%d", opID, kind, cur.PlanHash[:12], cur.Revision), Kind: kind, Actor: cur.Chain,
				Key: step.Key{Operation: step.OperationID(opID)}, Outcome: out, Reason: reason, PlanHash: cur.PlanHash, Details: detail(dt...)}
		}
		switch {
		case route.Kind == RouteDeny:
			sub.State = OpRejected
			if err := setOperationState(ctx, tx, t, opID, OpPlanned, OpRejected); err != nil {
				return err
			}
			if err := deleteOperationSecrets(ctx, tx, t, opID); err != nil {
				return err
			}
			return r.emit(ctx, tx, ev(KindOperationRejected, audit.Denied, "gate_denied"))
		case approved && (hold != HoldNone || route.Kind == RouteHold) && !outgrewBasis(cur.Hold, hold):
			// A re-plan with an unchanged hash keeps its approval (rule 8).
			sub.State = OpApproved
			return setOperationState(ctx, tx, t, opID, OpPlanned, OpApproved)
		case hold != HoldNone || route.Kind == RouteHold:
			reason := reholdReason(cur.Hold, hold, route)
			sub.State, sub.Hold = OpAwaitingApproval, reason
			if _, err := tx.Exec(ctx, `UPDATE public.operations SET hold_reason = $3, request_ref = NULLIF($4, ''),
  approved_by = NULL, approved_plan_hash = NULL, approved_at = NULL
WHERE tenant_id = $1::uuid AND id = $2::uuid`, t.String(), opID, string(reason), route.Ref); err != nil {
				return err
			}
			if err := setOperationState(ctx, tx, t, opID, OpPlanned, OpAwaitingApproval); err != nil {
				return err
			}
			if err := r.onHeld(ctx, tx, HeldOperation{Tenant: t, Operation: opID, Action: cur.Action, PlanHash: cur.PlanHash,
				Hold: reason, Origin: cur.Origin, Chain: cur.Chain, LinkRef: cur.LinkRef, RetryOf: cur.RetryOf, Items: sum.Items}, route.Ref); err != nil {
				return err
			}
			if err := r.onSpent(ctx, tx, t, opID, route.Ref, cur.Revision); err != nil {
				return err
			}
			kv := []any{"hold_reason", string(reason)}
			if hold == HoldITSMOrigin {
				kv = append(kv, "kernel_class", string(hold))
			}
			if cur.LinkRef != "" {
				kv = append(kv, "link_ref", cur.LinkRef)
			}
			if cur.RetryOf != "" {
				kv = append(kv, "retry_of", cur.RetryOf)
			}
			return r.emit(ctx, tx, ev(KindOperationHeld, audit.Success, string(reason), kv...))
		}
		sub.State = OpApproved
		return setOperationState(ctx, tx, t, opID, OpPlanned, OpApproved)
	})
	if err != nil {
		return sub, err
	}
	if sub.State == OpApproved {
		return r.queue(ctx, t, opID, sub)
	}
	return sub, nil
}

// queue moves approved -> queued and enqueues the first phase's chunk jobs in the same transaction, so
// a queued operation cannot lack its jobs. A plan past plan_valid_until is re-planned first (rule 9).
func (r *Runner) queue(ctx context.Context, t tenant.ID, opID string, sub Submission) (Submission, error) {
	if r.cfg.Jobs == nil {
		return sub, fmt.Errorf("%w: no job registry wired", ErrInvalid)
	}
	expired := false
	err := r.cfg.DB.WithTenant(ctx, t, func(ctx context.Context, tx store.Tx) error {
		cur, err := loadOp(ctx, tx, t, opID, true)
		if err != nil {
			return err
		}
		if cur.State != OpApproved {
			sub.State = cur.State
			return nil
		}
		if cur.ValidUntil != nil && !cur.ValidUntil.After(r.cfg.Now()) {
			expired = true
			return nil
		}
		if err := setOperationState(ctx, tx, t, opID, OpApproved, OpQueued); err != nil {
			return err
		}
		sub.State = OpQueued
		return r.enqueueNextPhase(ctx, tx, t, cur)
	})
	if err != nil {
		return sub, err
	}
	if expired {
		return r.Replan(ctx, t, opID)
	}
	return sub, nil
}

// Chunk job args: typed references only.
type chunkArgs struct {
	Operation string `json:"operation"`
	Revision  int    `json:"revision"`
	Phase     int    `json:"phase"`
	Chunk     int    `json:"chunk"`
}

// enqueueNextPhase enqueues one apply job per chunk of the lowest phase that still has planned items.
// The unique key (operation, revision, phase, chunk) only de-duplicates; correctness comes from the
// fenced claims.
func (r *Runner) enqueueNextPhase(ctx context.Context, tx store.Tx, t tenant.ID, op opRecord) error {
	var phase *int
	if err := tx.QueryRow(ctx, `SELECT min(phase) FROM public.operation_items
WHERE tenant_id = $1::uuid AND operation_id = $2::uuid AND state IN ('planned', 'running')`, t.String(), op.ID).Scan(&phase); err != nil {
		return fmt.Errorf("operation: next phase: %w", err)
	}
	if phase == nil {
		return nil
	}
	rows, err := tx.Query(ctx, `SELECT DISTINCT item_no / $4 FROM public.operation_items
WHERE tenant_id = $1::uuid AND operation_id = $2::uuid AND phase = $3 AND state IN ('planned', 'running') ORDER BY 1`,
		t.String(), op.ID, *phase, op.ChunkSize)
	if err != nil {
		return err
	}
	var chunks []int
	for rows.Next() {
		var c int
		if err := rows.Scan(&c); err != nil {
			rows.Close()
			return err
		}
		chunks = append(chunks, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, c := range chunks {
		if _, err := r.cfg.Jobs.Enqueue(ctx, tx, jobs.Job{Kind: JobApply, Tenant: t,
			Args:      chunkArgs{Operation: op.ID, Revision: op.Revision, Phase: *phase, Chunk: c},
			UniqueKey: fmt.Sprintf("%s:%d:%d:%d", op.ID, op.Revision, *phase, c)}); err != nil {
			return fmt.Errorf("operation: enqueueing chunk: %w", err)
		}
	}
	return nil
}

// Replan plans an operation again: after its input was edited, its plan expired, or the sweeper found
// it stale. Approvals bound to an unchanged plan hash survive; a changed hash clears them and the
// operation goes back through the gate (rule 8). Steps that were claimed make an operation
// un-re-plannable: only planned, awaiting_approval and approved operations re-plan.
func (r *Runner) Replan(ctx context.Context, t tenant.ID, opID string) (Submission, error) {
	var op opRecord
	var conns map[authority.NamingContextID]string
	err := r.cfg.DB.WithTenant(ctx, t, func(ctx context.Context, tx store.Tx) (err error) {
		if op, err = loadOp(ctx, tx, t, opID, false); err != nil {
			return err
		}
		conns, err = stepConnections(ctx, tx, t, opID)
		return err
	})
	if err != nil {
		return Submission{}, err
	}
	if op.Input == nil {
		return Submission{}, fmt.Errorf("%w: this operation carries a secret and cannot be re-planned; submit it again", ErrInvalid)
	}
	act, ok := r.cfg.Registry.Lookup(op.Action)
	if !ok {
		return Submission{}, fmt.Errorf("%w: %q", ErrUnknown, op.Action)
	}
	// The pin is checked before Plan, outside any transaction: firstPin(PinPersisted) keeps an exact pin
	// or fails (503, never another DC), and moves a non-exact pin only when its DC is gone (ADR-0005 rule 5).
	pin, err := r.replanPin(ctx, t, op, act.Describe(), conns)
	if err != nil {
		return Submission{}, err
	}
	pinsJSON, dsasJSON := pinColumns(pin)
	err = r.cfg.DB.WithTenant(ctx, t, func(ctx context.Context, tx store.Tx) error {
		cur, err := loadOp(ctx, tx, t, opID, true)
		if err != nil {
			return err
		}
		if cur.State != op.State || cur.Revision != op.Revision {
			return ErrConflict // changed while the DC was checked: the caller asks again
		}
		if err := setOperationState(ctx, tx, t, opID, cur.State, OpPlanning); err != nil {
			return err
		}
		// plan_items goes NULL: a crash before startChunkedPlan leaves a row the deadline sweep owns, not one
		// the chunk re-drive fills on top of the old plan's items.
		_, err = tx.Exec(ctx, `UPDATE public.operations SET plan_revision = plan_revision + 1, pins = $3::jsonb, dsa_guids = $4::jsonb, pin_exact = $5,
  plan_items = NULL, planning_deadline = now() + $6 * interval '1 millisecond'
WHERE tenant_id = $1::uuid AND id = $2::uuid`, t.String(), opID, pinsJSON, dsasJSON, pin.Exact(), r.cfg.PlanDeadline.Milliseconds())
		return err
	})
	if err != nil {
		return Submission{}, err
	}
	// Preauth runs again before Plan reads anything (P4): the requester's scope may have shrunk since the
	// submit. The requester is op.Chain, never the approver or the caller of the re-plan. A refusal, or a
	// directory error on the pin, ends the plan as plan_failed.
	pctx, cancel := context.WithTimeout(ctx, r.cfg.PlanTimeout)
	defer cancel()
	err = func() error {
		d := act.Describe()
		refs, err := r.addressedRefs(pctx, act, Input(op.Input))
		if err != nil {
			return err
		}
		rs, err := r.preauthScope(pctx, op, d, refs)
		if err != nil {
			return err
		}
		return r.preauthLive(pctx, op, d, pin, rs)
	}()
	if err != nil {
		op.Revision++ // this re-plan's own revision: a later one is never failed by it
		return r.failPlan(ctx, t, op, err)
	}
	return r.planAndRoute(ctx, pctx, t, opID, Input(op.Input), nil, 0)
}

// stepConnections maps each naming context an operation's planned steps wrote to its connection.
func stepConnections(ctx context.Context, tx store.Tx, t tenant.ID, opID string) (map[authority.NamingContextID]string, error) {
	rows, err := tx.Query(ctx, `SELECT DISTINCT naming_context, connection_id FROM public.operation_steps
WHERE tenant_id = $1::uuid AND operation_id = $2::uuid AND naming_context <> ''`, t.String(), opID)
	if err != nil {
		return nil, fmt.Errorf("operation: reading step connections: %w", err)
	}
	defer rows.Close()
	out := map[authority.NamingContextID]string{}
	for rows.Next() {
		var nc, conn string
		if err := rows.Scan(&nc, &conn); err != nil {
			return nil, err
		}
		out[authority.NamingContextID(nc)] = conn
	}
	return out, rows.Err()
}

// Status reads an operation's current state and item counts, for the API's progress view.
type Status struct {
	Operation step.OperationID
	State     OperationState
	PlanHash  string
	Hold      HoldReason
	// Input is what was submitted, empty for a SecretInput action. A route that derives the operation ID
	// from its Idempotency-Key compares it, to tell a replay from a key used again.
	Input Input
	Items map[ItemState]int
	Steps map[StepState]int
}

// StatusOf returns the persisted state of an operation.
func (r *Runner) StatusOf(ctx context.Context, t tenant.ID, opID string) (Status, error) {
	var st Status
	err := r.cfg.DB.WithTenant(ctx, t, func(ctx context.Context, tx store.Tx) error {
		op, err := loadOp(ctx, tx, t, opID, false)
		if err != nil {
			return err
		}
		st = Status{Operation: step.OperationID(op.ID), State: op.State, PlanHash: op.PlanHash, Hold: op.Hold,
			Input: Input(op.Input), Items: map[ItemState]int{}, Steps: map[StepState]int{}}
		rows, err := tx.Query(ctx, `SELECT state, count(*) FROM public.operation_items WHERE tenant_id = $1::uuid AND operation_id = $2::uuid GROUP BY state`, t.String(), opID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var s string
			var n int
			if err := rows.Scan(&s, &n); err != nil {
				rows.Close()
				return err
			}
			st.Items[ItemState(s)] = n
		}
		rows.Close()
		rows, err = tx.Query(ctx, `SELECT state, count(*) FROM public.operation_steps WHERE tenant_id = $1::uuid AND operation_id = $2::uuid GROUP BY state`, t.String(), opID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var s string
			var n int
			if err := rows.Scan(&s, &n); err != nil {
				return err
			}
			st.Steps[StepState(s)] = n
		}
		return rows.Err()
	})
	return st, err
}

func newUUID() string {
	var b [16]byte
	if _, err := crand.Read(b[:]); err != nil {
		panic("operation: no entropy: " + err.Error())
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := fmt.Sprintf("%x", b)
	return strings.Join([]string{h[0:8], h[8:12], h[12:16], h[16:20], h[20:32]}, "-")
}

// Job kinds of the persisted path (rule 6).
const (
	JobPlan      = "operation.plan"
	JobApply     = "operation.apply"
	JobVerify    = "operation.verify"
	JobReconcile = "operation.reconcile"
	JobSweep     = "operation.sweep"
)

type verifyArgs struct {
	Operation string `json:"operation"`
}
