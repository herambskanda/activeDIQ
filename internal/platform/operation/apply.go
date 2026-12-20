package operation

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math/rand/v2"
	"slices"
	"strings"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/secret"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// The life of a directory step (ADR-0005 rule 6): claim in one short transaction and commit; re-check
// and write through the Action with no transaction open; record the result, with its audit event, in a
// second short transaction fenced by the attempt number.

// txFunc opens one short tenant transaction. A job body passes its TenantTx.Run, which fences on the
// job's own claim; other callers pass a closure over the database.
type txFunc func(ctx context.Context, fn func(ctx context.Context, tx store.Tx) error) error

func (r *Runner) txFor(t tenant.ID) txFunc {
	return func(ctx context.Context, fn func(ctx context.Context, tx store.Tx) error) error {
		return r.cfg.DB.WithTenant(ctx, t, fn)
	}
}

var (
	errBusy       = errors.New("operation: all write slots on the pinned DC are in use")
	errSuperseded = errors.New("operation: this attempt no longer owns the step")
)

// claimed is a step this process holds the claim of.
type claimed struct {
	op        opRecord
	act       Action
	d         Descriptor
	key       step.Key
	attempt   int
	claimedAt time.Time
	plan      StepPlan
	conn, dc  string
	// stored is the step row's outcome, for the deferred read-back.
	stored Outcome
	cred   bool
	// credentialID is the DM-11 row of the connection's bound credential, resolved once at claim time
	// before the write and stored on the step row (T-1629). It is stamped on the audit event of a
	// directory-write step, never the bind name.
	credentialID string
	// unresolved marks a directory-write step that never wrote because its credential could not be
	// named; its event carries no dc/credential_id, since nothing was transported.
	unresolved bool
}

func (c *claimed) event(r *Runner, o audit.Outcome, reason string, recovered bool) audit.Event {
	ev := audit.Event{ID: fmt.Sprintf("op-%s-i%d-s%d", c.key.Operation, c.key.Item, c.key.Step), Kind: c.d.AuditKind,
		Actor: c.op.Chain, Target: c.plan.Target, Key: c.key, Outcome: o, Reason: reason, PlanHash: c.op.PlanHash,
		Changes: changesOf(c.plan.Target, c.plan.Diff)}
	// A step that writes to a directory (it has a pinned DC) names the DC and the credential it was
	// transported by, so an auditor can join a DC log line to this event from the exported chain alone.
	// Never the bind account name or SID: DM-11 metadata is their single source (T-1601 section 5).
	if c.dc != "" && !c.unresolved {
		ev.Details = detail("credential_id", c.credentialID, "dc", c.dc)
	}
	if recovered {
		ev.Details = mergeDetails(ev.Details, detail("recovered", true))
	}
	return ev
}

// mergeDetails returns a and b as one slice in strictly increasing key order; on a duplicate key b wins.
func mergeDetails(a, b []audit.Detail) []audit.Detail {
	m := make(map[string]audit.Detail, len(a)+len(b))
	for _, d := range a {
		m[d.Key] = d
	}
	for _, d := range b {
		m[d.Key] = d
	}
	out := slices.Collect(maps.Values(m))
	slices.SortFunc(out, func(x, y audit.Detail) int { return strings.Compare(x.Key, y.Key) })
	return out
}

// claimNext claims the next planned step of one chunk of one phase, or returns nil when none is left.
// The operation row is locked first, so a cancel and a claim serialise; SKIP LOCKED keeps two workers
// from taking the same step; the advisory lock plus the count keep the writes per (connection, DC)
// within the slot limit (rule 5).
func (r *Runner) claimNext(ctx context.Context, tx store.Tx, t tenant.ID, opID string, phase, chunk int) (*claimed, error) {
	op, err := loadOp(ctx, tx, t, opID, true)
	if err != nil {
		return nil, err
	}
	if op.State != OpQueued && op.State != OpRunning {
		return nil, nil // cancelled, cancelling or finished: nothing to claim
	}
	var item, stp int
	var plan []byte
	var conn, dc string
	var cred bool
	err = tx.QueryRow(ctx, `SELECT s.item_no, s.step_no, s.plan, s.connection_id, COALESCE(s.dc_host, ''), s.credential
FROM public.operation_steps s
JOIN public.operation_items i ON i.tenant_id = s.tenant_id AND i.operation_id = s.operation_id AND i.item_no = s.item_no
WHERE s.tenant_id = $1::uuid AND s.operation_id = $2::uuid AND s.state = 'planned' AND i.phase = $3 AND s.item_no / $4 = $5
ORDER BY s.item_no, s.step_no LIMIT 1 FOR UPDATE OF s SKIP LOCKED`, t.String(), opID, phase, op.ChunkSize, chunk).
		Scan(&item, &stp, &plan, &conn, &dc, &cred)
	if err != nil {
		if store.IsNoRows(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("operation: finding a step to claim: %w", err)
	}
	if dc != "" {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, t.String()+"|"+conn+"|"+dc); err != nil {
			return nil, fmt.Errorf("operation: slot lock: %w", err)
		}
		var busy int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM public.operation_steps WHERE tenant_id = $1::uuid AND state = 'applying'
AND connection_id = $2 AND dc_host = $3 AND claimed_until > now()`, t.String(), conn, dc).Scan(&busy); err != nil {
			return nil, fmt.Errorf("operation: counting slots: %w", err)
		}
		if busy >= r.cfg.Slots {
			return nil, errBusy
		}
	}
	c := &claimed{op: op, key: step.Key{Operation: step.OperationID(opID), Item: item, Step: stp}, conn: conn, dc: dc, cred: cred}
	if err := json.Unmarshal(plan, &c.plan); err != nil {
		return nil, fmt.Errorf("operation: corrupt plan: %w", err)
	}
	act, ok := r.cfg.Registry.Lookup(op.Action)
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknown, op.Action)
	}
	c.act, c.d = act, act.Describe()
	if op.State == OpQueued {
		if err := setOperationState(ctx, tx, t, opID, OpQueued, OpRunning); err != nil {
			return nil, err
		}
		if err := r.emit(ctx, tx, audit.Event{ID: "op-" + opID + "-started", Kind: KindOperationStarted, Actor: op.Chain,
			Key: step.Key{Operation: step.OperationID(opID)}, Outcome: audit.Success, PlanHash: op.PlanHash}); err != nil {
			return nil, err
		}
	}
	if c.attempt, c.claimedAt, err = claimStep(ctx, tx, t, c.key, r.cfg.Lease); err != nil {
		return nil, err
	}
	if err := setItemState(ctx, tx, t, opID, item, ItemPlanned, ItemRunning, ""); err != nil {
		return nil, err
	}
	return c, nil
}

// RunChunk drives one chunk of one phase of an operation: it claims, writes and records its steps one
// after another until the chunk has none left. It is the body of operation.apply.
func (r *Runner) RunChunk(ctx context.Context, t tenant.ID, tx txFunc, a chunkArgs) error {
	idle := 0
	for ctx.Err() == nil {
		var c *claimed
		err := tx(ctx, func(ctx context.Context, q store.Tx) (err error) {
			c, err = r.claimNext(ctx, q, t, a.Operation, a.Phase, a.Chunk)
			return err
		})
		switch {
		case errors.Is(err, errBusy):
			idle++
			if idle > 600 {
				return err
			}
			r.sleep(r.cfg.Backoff)
			continue
		case err != nil:
			return err
		case c == nil:
			return tx(ctx, func(ctx context.Context, q store.Tx) error { return r.settle(ctx, q, t, a.Operation) })
		}
		idle = 0
		if err := r.execute(ctx, t, tx, c); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func (r *Runner) mintFor(c *claimed, attempt int, sec secret.Secret) (step.Step, func(), error) {
	q := r.cfg.Authz.FactsQuery(c.op.Chain, c.d.Permission, c.plan.Target)
	pin := r.pinFromOp(c.op, c.d)
	return minter.Mint(step.Spec{
		Key: c.key, Attempt: attempt, Actor: c.op.Chain, NC: c.plan.Target.NC, Pins: pin.Pins(), DSAs: pin.DSAs(), Query: q, Digest: stepDigest(c.plan), Secret: sec,
		Recheck: func(ctx context.Context, f authority.Facts) error {
			return r.recheck(ctx, c.op.Tenant, c.op.Chain, c.d.Permission, c.plan.Target, f)
		},
	})
}

// execute writes one claimed step and records the outcome.
func (r *Runner) execute(ctx context.Context, t tenant.ID, tx txFunc, c *claimed) error {
	// Name the credential before anything is written (T-1629): no credential, no write.
	switch ok, err := r.ensureCredential(ctx, t, tx, c); {
	case errors.Is(err, errCredentialUnresolved):
		return r.noCredential(ctx, t, tx, c)
	case err != nil:
		return err
	case !ok:
		return nil // another attempt owns the step
	}
	var sec secret.Secret
	if c.d.SecretInput {
		err := tx(ctx, func(ctx context.Context, q store.Tx) (err error) {
			sec, err = r.takeSecret(ctx, q, t, c.key)
			return err
		})
		if errors.Is(err, ErrSecretExpired) {
			return r.record(ctx, t, tx, c, recordSpec{failed: "secret_expired"})
		}
		defer sec.Destroy()
		if err != nil {
			return err
		}
	}
	// The Action's directory calls resolve their connection under the tenant on the context, and read on
	// the operation's pinned DC.
	wctx, cancel := context.WithCancelCause(r.pinFromOp(c.op, c.d).StepCtx(ctx))
	defer cancel(nil)
	r.renewLoop(wctx, cancel, t, tx, c)
	tries := 1
	for {
		err := tx(ctx, func(ctx context.Context, q store.Tx) error { return r.checkStanding(ctx, q, t, claimOf(c.op)) })
		if ctx.Err() != nil {
			return ctx.Err() // shutting down: nothing is written and the claim lapses
		}
		if errors.Is(err, ErrStandingUnavailable) || (err != nil && !errors.Is(err, ErrApprovalLapsed)) {
			return err // the lookup failed: the claim lapses and the step is tried again
		}
		if err != nil {
			return r.record(ctx, t, tx, c, recordSpec{failed: ReasonApprovalLapsed, outcome: audit.Denied})
		}
		stp, revoke, err := r.mintFor(c, c.attempt, sec)
		if err != nil {
			return r.record(ctx, t, tx, c, recordSpec{failed: "mint_failed"})
		}
		out, aerr := c.act.Apply(wctx, stp, c.plan)
		revoke()
		if context.Cause(wctx) == errSuperseded {
			return nil // another attempt owns the step; this result changes nothing
		}
		switch {
		case aerr == nil:
			return r.verifyAndRecord(ctx, t, tx, c, out, false)
		case errors.Is(aerr, ErrTransient) && tries < r.cfg.Attempts:
			tries++
			r.sleep(r.backoffFor(tries))
			err := tx(ctx, func(ctx context.Context, q store.Tx) (err error) {
				c.attempt, err = takeoverStep(ctx, q, t, c.key, c.attempt, r.cfg.Lease, false)
				return err
			})
			if errors.Is(err, ErrConflict) {
				return nil
			}
			if err != nil {
				return err
			}
			continue
		case errors.Is(aerr, ErrTransient):
			return r.afterRetries(ctx, t, tx, c)
		case errors.Is(aerr, step.ErrDenied), errors.Is(aerr, ErrDenied):
			return r.record(ctx, t, tx, c, recordSpec{failed: "denied", outcome: audit.Denied})
		case errors.Is(aerr, ErrStaleState):
			return r.record(ctx, t, tx, c, recordSpec{failed: "stale_state"})
		case errors.Is(aerr, ErrOutcomeUnknown):
			return r.record(ctx, t, tx, c, recordSpec{failed: "outcome_unknown"})
		case errors.Is(aerr, ErrSecretExpired):
			return r.record(ctx, t, tx, c, recordSpec{failed: "secret_expired"})
		}
		return r.record(ctx, t, tx, c, recordSpec{failed: "apply_failed"})
	}
}

func (r *Runner) backoffFor(try int) time.Duration {
	d := r.cfg.Backoff << min(try-1, 6)
	return d/2 + time.Duration(rand.Int64N(int64(d/2)+1))
}

// renewLoop extends the claim while the write runs. If the claim was superseded it cancels the write's
// context with errSuperseded, so the attempt stops and its result is dropped.
func (r *Runner) renewLoop(ctx context.Context, cancel context.CancelCauseFunc, t tenant.ID, tx txFunc, c *claimed) {
	go func() {
		tick := time.NewTicker(r.cfg.Lease / 3)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
			var owned bool
			err := tx(ctx, func(ctx context.Context, q store.Tx) (err error) {
				owned, err = renewStep(ctx, q, t, c.key, c.attempt, r.cfg.Lease)
				return err
			})
			if err == nil && !owned {
				cancel(errSuperseded)
				return
			}
		}
	}()
}

// afterRetries reads the target on the pin once the transient-error limit is spent (rule 6): the
// after-state in place means the write landed and the step is applied, not failed; the before-state
// means it did not; anything unreadable leaves the step claimed for the reconciler.
func (r *Runner) afterRetries(ctx context.Context, t tenant.ID, tx txFunc, c *claimed) error {
	pin := r.pinFromOp(c.op, c.d)
	obs, err := c.act.(Observer).Observe(pin.StepCtx(ctx), pin.Pins(), c.plan, c.claimedAt)
	switch {
	case err != nil:
		return nil // stays applying; the lease lapses and the reconciler decides
	case obs == ObservedAfter && !c.cred:
		return r.verifyAndRecord(ctx, t, tx, c, Outcome{AlreadyApplied: true}, true)
	case obs == ObservedAfter:
		return r.verifyAndRecord(ctx, t, tx, c, Outcome{}, true)
	case obs == ObservedBefore:
		return r.record(ctx, t, tx, c, recordSpec{failed: "retries_exhausted"})
	}
	return r.record(ctx, t, tx, c, recordSpec{failed: "stale_state"})
}

// verifyAndRecord runs Verify and records applied -> verified / verify_failed, or applied alone when
// the read-back must wait (Entra, a lost DC).
func (r *Runner) verifyAndRecord(ctx context.Context, t tenant.ID, tx txFunc, c *claimed, out Outcome, recovered bool) error {
	base := recordSpec{applied: true, recovered: recovered, out: out}
	var v Verdict
	var verr error
	stp, revoke, merr := r.mintFor(c, c.attempt, secret.Secret{})
	if merr == nil {
		v, verr = c.act.Verify(r.pinFromOp(c.op, c.d).StepCtx(ctx), stp, c.plan, out)
		v.Reason = cleanReason(v.Reason)
		revoke()
	}
	// Source 1, the connector's step-9 report: it counts at once and outranks every other reason,
	// whatever Verify or the mint said (ADR-0005 rule 7).
	if len(out.Tier0) > 0 {
		base.verifyFailed = ReasonTier0AfterWrite
		base.t0 = &tier0Report{findings: out.Tier0, source: Tier0SourceConnector, dc: c.op.Pins[c.plan.Target.NC], also: otherReason(merr, verr, v)}
		return r.record(ctx, t, tx, c, base)
	}
	if merr == nil && errors.Is(verr, ErrDeferVerify) {
		base.deferred = true
		return r.record(ctx, t, tx, c, base)
	}
	// Source 2, the server's own re-read of every touched object; it does not depend on the connector.
	if rep := r.rereadTier0(ctx, c); rep != nil {
		base.verifyFailed = ReasonTier0AfterWrite
		rep.also = otherReason(merr, verr, v)
		base.t0 = rep
		return r.record(ctx, t, tx, c, base)
	}
	switch {
	case merr != nil:
		base.verifyFailed = "mint_failed"
	case verr != nil:
		base.verifyFailed = "verify_error"
	case !v.OK:
		base.verifyFailed = v.Reason
		if v.Reason == "" {
			base.verifyFailed = "verify_failed"
		}
		if v.Reason == ReasonTier0AfterWrite { // the Action's own finding
			base.t0 = &tier0Report{findings: v.Tier0, source: Tier0SourceAction, dc: c.op.Pins[c.plan.Target.NC]}
		}
	default:
		base.verified, base.object = true, v.Object
	}
	return r.record(ctx, t, tx, c, base)
}

// recordSpec says what to record for a step.
type recordSpec struct {
	failed       string // applying -> failed, with this reason
	outcome      audit.Outcome
	notRun       bool // applying -> not_run (a cancelled operation's step that never wrote)
	applied      bool // applying -> applied, then onward below
	verified     bool
	object       string // the confirmed Verdict.Object; set only with verified
	verifyFailed string
	deferred     bool
	recovered    bool
	out          Outcome
	t0           *tier0Report // set with verifyFailed == ReasonTier0AfterWrite
}

// ensureCredential names the DM-11 credential of a directory-write step's connection and stores it on
// the step row, fenced by the attempt. It runs BEFORE the write: if it fails the step does not write
// (callers record credential_unresolved), so a write on the DC is never left without its credential_id.
// A value already stored by the first claim wins, so a retry or takeover keeps the original. A false ok
// means the attempt was superseded.
func (r *Runner) ensureCredential(ctx context.Context, t tenant.ID, tx txFunc, c *claimed) (ok bool, err error) {
	if c.dc == "" || c.credentialID != "" {
		return true, nil
	}
	id, err := r.cfg.Credentials.CredentialOf(ctx, t, c.conn)
	if err == nil && id == "" {
		err = errors.New("connection has no credential")
	}
	if err != nil {
		r.logCredentialUnresolved(ctx, c, err)
		return true, fmt.Errorf("%w: %w", errCredentialUnresolved, err)
	}
	var stored string
	err = tx(context.WithoutCancel(ctx), func(ctx context.Context, q store.Tx) error {
		stored = ""
		e := q.QueryRow(ctx, `UPDATE public.operation_steps SET credential_id = CASE WHEN credential_id = '' THEN $6 ELSE credential_id END
WHERE tenant_id = $1::uuid AND operation_id = $2::uuid AND item_no = $3 AND step_no = $4 AND state = 'applying' AND attempt = $5
RETURNING credential_id`, t.String(), string(c.key.Operation), c.key.Item, c.key.Step, c.attempt, id).Scan(&stored)
		if store.IsNoRows(e) {
			return nil
		}
		return e
	})
	if err != nil {
		return true, fmt.Errorf("operation: storing the step's credential id: %w", err)
	}
	if stored == "" {
		return false, nil
	}
	c.credentialID = stored
	return true, nil
}

// logCredentialUnresolved tells operations why a step could not name its credential: the error class and
// the step key, never the credential or the error's text (a store error can carry values).
func (r *Runner) logCredentialUnresolved(ctx context.Context, c *claimed, err error) {
	class := "lookup_failed"
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		class = "lookup_cancelled"
	}
	slog.WarnContext(ctx, "operation: step credential unresolved",
		"operation", string(c.key.Operation), "item", c.key.Item, "step", c.key.Step, "class", class)
}

var errCredentialUnresolved = errors.New("operation: the connection's credential could not be resolved")

// noCredential records a directory-write step that did not write because its credential is unresolved.
func (r *Runner) noCredential(ctx context.Context, t tenant.ID, tx txFunc, c *claimed) error {
	c.unresolved = true
	return r.record(ctx, t, tx, c, recordSpec{failed: "credential_unresolved"})
}

// record is the second short transaction: state, item, event and secret deletion commit together,
// fenced by the attempt. A superseded attempt records nothing.
func (r *Runner) record(ctx context.Context, t tenant.ID, tx txFunc, c *claimed, s recordSpec) error {
	rctx := context.WithoutCancel(ctx) // a recorded outcome is never lost to a shutdown
	err := r.alerted(rctx, t, tx, func(ctx context.Context, q store.Tx, raise raiser) error {
		return r.recordIn(ctx, q, t, c, s, raise)
	})
	if errors.Is(err, errSuperseded) {
		// A superseded attempt changes no step or item state, but a Tier-0 signal it saw is the
		// protective control's input: audit it, request cancel and alert regardless.
		if s.verifyFailed == ReasonTier0AfterWrite {
			return r.tier0Superseded(rctx, t, tx, c, s.t0)
		}
		return nil
	}
	return err
}

func (r *Runner) recordIn(ctx context.Context, q store.Tx, t tenant.ID, c *claimed, s recordSpec, raise raiser) error {
	opID := string(c.key.Operation)
	var outJSON []byte
	if s.applied {
		outJSON = encodeStoredOutcome(s.out)
	}
	own := func(from, to StepState, reason string, recovered bool, out []byte) error {
		ok, err := recordStep(ctx, q, t, c.key, c.attempt, from, to, reason, recovered, out)
		if err != nil {
			return err
		}
		if !ok {
			return errSuperseded
		}
		return nil
	}
	var item ItemState
	var ev audit.Event
	switch {
	case s.failed != "":
		if err := own(StepApplying, StepFailed, s.failed, false, nil); err != nil {
			return err
		}
		o := s.outcome
		if o == "" {
			o = audit.Failure
		}
		item, ev = ItemFailed, c.event(r, o, s.failed, false)
	case s.notRun:
		if err := own(StepApplying, StepNotRun, "cancelled", false, nil); err != nil {
			return err
		}
		item = ItemCancelled
	case s.applied:
		if err := own(StepApplying, StepApplied, "", s.recovered, outJSON); err != nil {
			return err
		}
		if r.cfg.OnApplied != nil && c.dc != "" {
			names := make([]string, 0, len(c.plan.Diff))
			values := make(map[string][]string, len(c.plan.Diff))
			for _, d := range c.plan.Diff {
				names = append(names, d.Attribute)
				if !d.Secret {
					values[d.Attribute] = append([]string(nil), d.After...)
				}
			}
			if err := r.cfg.OnApplied(ctx, q, AppliedStep{Tenant: t, Operation: opID, Item: c.key.Item, Step: c.key.Step, Target: c.plan.Target,
				Kind: c.plan.Kind, Attributes: names, Values: values, AppliedAt: r.cfg.Now(), Requester: c.op.Chain.Requester, StartedAt: c.claimedAt}); err != nil {
				return err
			}
		}
		switch {
		case s.verified:
			if err := own(StepApplied, StepVerified, "", false, nil); err != nil {
				return err
			}
			if err := recordRef(ctx, q, t, c, s.object); err != nil {
				return err
			}
			item, ev = ItemSucceeded, c.event(r, audit.Success, "applied", s.recovered)
		case s.verifyFailed != "":
			if err := own(StepApplied, StepVerifyFailed, s.verifyFailed, false, nil); err != nil {
				return err
			}
			item, ev = ItemFailed, c.event(r, audit.Failure, s.verifyFailed, s.recovered)
			ev.Details = mergeDetails(ev.Details, s.t0.details(c))
		default: // deferred: the write is done; the read-back is driven later
			ev = c.event(r, audit.Success, "applied_verification_pending", s.recovered)
			ev.ID += "-pending"
		}
	}
	if item != "" {
		if err := setItemState(ctx, q, t, opID, c.key.Item, ItemRunning, item, s.failed+s.verifyFailed); err != nil {
			return err
		}
	}
	if ev.ID != "" {
		if err := r.emit(ctx, q, ev); err != nil {
			return err
		}
	}
	if item != "" {
		if err := deleteSecret(ctx, q, t, c.key); err != nil {
			return err
		}
	}
	if s.verifyFailed == ReasonTier0AfterWrite {
		if err := r.cancelOnTier0(ctx, q, t, c, s.t0, false, raise); err != nil {
			return err
		}
	}
	return r.settle(ctx, q, t, opID)
}

// recordRef writes the directory ref of a verified create, move or restore, in the transaction that records
// the step (P7): a failed commit leaves neither. Only a verified step reaches it.
func recordRef(ctx context.Context, q store.Tx, t tenant.ID, c *claimed, object string) error {
	rr, ok := c.act.(RefRecorder)
	if !ok || object == "" {
		return nil
	}
	ref, ok := rr.Ref(c.plan, object)
	if !ok {
		return nil
	}
	var container any
	if ref.Container != "" {
		container = ref.Container
	}
	if _, err := q.Exec(ctx, `INSERT INTO public.operation_directory_refs
  (tenant_id, operation_id, item_no, step_no, connection_id, naming_context, object_guid, container_guid, class, kind)
VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6, $7::uuid, $8::uuid, $9, $10)
ON CONFLICT DO NOTHING`, t.String(), string(c.key.Operation), c.key.Item, c.key.Step, c.plan.Target.Connection,
		string(c.plan.Target.NC), object, container, ref.Class, ref.Kind); err != nil {
		return fmt.Errorf("operation: recording the directory ref: %w", err)
	}
	return nil
}

// ReasonTier0AfterWrite is the Verify reason for a step whose write left a touched object in Tier-0
// (ADR-0005 rule 7, TM-F-T0GUARD rule 11). It takes precedence over every other Verify reason.
const ReasonTier0AfterWrite = "tier0_after_write"

// cancelOnTier0 requests cancel of a running operation in the transaction that records the step
// (running -> cancelling, so no further item is started), audits the whole finding and raises the
// critical alert. An operation that is
// no longer running (already settled, or already cancelling) is not moved: the signal is only audited.
func (r *Runner) cancelOnTier0(ctx context.Context, q store.Tx, t tenant.ID, c *claimed, rep *tier0Report, superseded bool, raise raiser) error {
	opID := string(c.key.Operation)
	op, err := loadOp(ctx, q, t, opID, true)
	if err != nil {
		return err
	}
	id := fmt.Sprintf("op-%s-i%d-s%d-tier0", opID, c.key.Item, c.key.Step)
	if superseded {
		id = fmt.Sprintf("op-%s-i%d-s%d-a%d-tier0", opID, c.key.Item, c.key.Step, c.attempt)
	}
	ev := audit.Event{ID: id, Kind: KindOperationCancelled,
		Actor: op.Chain, Target: c.plan.Target, Key: c.key, Outcome: audit.Success, Reason: ReasonTier0AfterWrite, PlanHash: op.PlanHash}
	if op.State == OpRunning {
		if err := setOperationState(ctx, q, t, opID, OpRunning, OpCancelling); err != nil {
			return err
		}
		ev.Details = detail("cancel_requested", true, "superseded", superseded)
	} else {
		ev.Details = detail("cancel_requested", false, "operation_state", op.State, "superseded", superseded)
	}
	found := c.reportFor(rep)
	ev.Details = mergeDetails(ev.Details, mergeDetails(found.details(c), alertDetails(SeverityCritical, ReasonTier0AfterWrite)))
	if err := r.emit(ctx, q, ev); err != nil {
		return err
	}
	return raise(ctx, q, Alert{Key: id, Severity: SeverityCritical, Reason: ReasonTier0AfterWrite, Operation: opID,
		Objects: found.findings, Source: found.source, DC: found.dc, Step: c.key, Attempt: c.attempt, Initiator: c.op.Chain})
}

// tier0Superseded handles a tier0_after_write verdict from an attempt that no longer owns the step:
// the step and item are left exactly as the owning attempt recorded them, but the signal is audited
// (event id distinct per attempt, superseded=true), a running operation is moved to cancelling and the
// critical alert is raised. Detection must not fail open on the attempt that happened to be superseded.
func (r *Runner) tier0Superseded(ctx context.Context, t tenant.ID, tx txFunc, c *claimed, rep *tier0Report) error {
	return r.alerted(ctx, t, tx, func(ctx context.Context, q store.Tx, raise raiser) error {
		return r.cancelOnTier0(ctx, q, t, c, rep, true, raise)
	})
}

// settle looks at the whole operation in the recording transaction and, when nothing is left to do,
// moves it to its terminal state; when a phase is done it enqueues the next one in the same
// transaction (rule 6). The sweeper calls it too, as the backstop for a lost job.
func (r *Runner) settle(ctx context.Context, q store.Tx, t tenant.ID, opID string) error {
	op, err := loadOp(ctx, q, t, opID, true)
	if err != nil {
		return err
	}
	if op.State != OpRunning && op.State != OpCancelling {
		return nil
	}
	counts := map[ItemState]int{}
	rows, err := q.Query(ctx, `SELECT state, count(*) FROM public.operation_items WHERE tenant_id = $1::uuid AND operation_id = $2::uuid GROUP BY state`, t.String(), opID)
	if err != nil {
		return fmt.Errorf("operation: counting items: %w", err)
	}
	for rows.Next() {
		var s string
		var n int
		if err := rows.Scan(&s, &n); err != nil {
			rows.Close()
			return err
		}
		counts[ItemState(s)] = n
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if counts[ItemRunning] > 0 {
		return nil // a step is still in flight or waiting for its read-back
	}
	ev := audit.Event{Actor: op.Chain, Key: step.Key{Operation: step.OperationID(opID)}, PlanHash: op.PlanHash}
	if op.State == OpCancelling {
		if err := r.cancelPlanned(ctx, q, t, opID); err != nil {
			return err
		}
		if err := setOperationState(ctx, q, t, opID, OpCancelling, OpCancelled); err != nil {
			return err
		}
		if err := deleteOperationSecrets(ctx, q, t, opID); err != nil {
			return err
		}
		ev.ID, ev.Kind, ev.Outcome, ev.Reason = "op-"+opID+"-cancelled", KindOperationCancelled, audit.Success, "cancelled"
		return r.emit(ctx, q, ev)
	}
	if counts[ItemPlanned] > 0 {
		return r.enqueueNextPhase(ctx, q, t, op)
	}
	bad := counts[ItemFailed] + counts[ItemBlocked]
	next := OpSucceeded
	switch {
	case bad > 0 && counts[ItemSucceeded] == 0:
		next = OpFailed
	case bad > 0:
		next = OpPartiallySucceeded
	}
	if err := setOperationState(ctx, q, t, opID, OpRunning, next); err != nil {
		return err
	}
	if err := deleteOperationSecrets(ctx, q, t, opID); err != nil {
		return err
	}
	ev.ID, ev.Kind, ev.Reason = "op-"+opID+"-completed", KindOperationCompleted, string(next)
	ev.Outcome = audit.Success
	if next != OpSucceeded {
		ev.Outcome = audit.Failure
	}
	ev.Details = detail("blocked", counts[ItemBlocked], "failed", counts[ItemFailed], "skipped", counts[ItemSkipped], "succeeded", counts[ItemSucceeded])
	return r.emit(ctx, q, ev)
}

// cancelPlanned moves every still-planned item and step of an operation to cancelled / not_run.
func (r *Runner) cancelPlanned(ctx context.Context, q store.Tx, t tenant.ID, opID string) error {
	rows, err := q.Query(ctx, `SELECT item_no FROM public.operation_items WHERE tenant_id = $1::uuid AND operation_id = $2::uuid AND state = 'planned' ORDER BY item_no`, t.String(), opID)
	if err != nil {
		return err
	}
	var items []int
	for rows.Next() {
		var n int
		if err := rows.Scan(&n); err != nil {
			rows.Close()
			return err
		}
		items = append(items, n)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, n := range items {
		if err := setItemState(ctx, q, t, opID, n, ItemPlanned, ItemCancelled, "cancelled"); err != nil {
			return err
		}
	}
	return setStepNotRun(ctx, q, t, opID, -1)
}

// CancelHeldTx cancels, inside the caller's tenant transaction, an operation still held awaiting
// approval. The state is read under the row lock, so one released meanwhile is refused with ErrConflict
// and left running. An operation already cancelled is left as it is. Only the requester may cancel.
func (r *Runner) CancelHeldTx(ctx context.Context, tx store.Tx, t tenant.ID, actor authority.Chain, opID string) error {
	op, err := loadOp(ctx, tx, t, opID, true)
	if err != nil {
		return err
	}
	if op.Chain.Requester.ID != actor.Requester.ID {
		return fmt.Errorf("%w: only the requester cancels an operation", ErrDenied)
	}
	switch op.State {
	case OpCancelled:
		return nil
	case OpAwaitingApproval:
		return r.cancelUnrun(ctx, tx, t, op, cancelRequested(op, actor))
	}
	return fmt.Errorf("%w: operation is %s", ErrConflict, op.State)
}

func cancelRequested(op opRecord, actor authority.Chain) audit.Event {
	return audit.Event{ID: "op-" + op.ID + "-cancel-requested", Kind: KindOperationCancelled, Actor: actor,
		Key: step.Key{Operation: step.OperationID(op.ID)}, Outcome: audit.Success, Reason: "cancel_requested", PlanHash: op.PlanHash}
}

// cancelUnrun moves an operation that has not started to cancelled and records ev for it.
func (r *Runner) cancelUnrun(ctx context.Context, q store.Tx, t tenant.ID, op opRecord, ev audit.Event) error {
	if err := r.cancelPlanned(ctx, q, t, op.ID); err != nil {
		return err
	}
	if err := setOperationState(ctx, q, t, op.ID, op.State, OpCancelled); err != nil {
		return err
	}
	if err := deleteOperationSecrets(ctx, q, t, op.ID); err != nil {
		return err
	}
	if err := clearPlanningDeadline(ctx, q, t, op.ID); err != nil {
		return err
	}
	ev.Reason = "cancelled"
	return r.emit(ctx, q, ev)
}

// Cancel cancels an operation. Before it runs it goes straight to cancelled; while it runs it goes to
// cancelling, in-flight steps finish and are recorded, nothing new is claimed, and the last recording
// transaction completes the cancel. Only the requester may cancel.
func (r *Runner) Cancel(ctx context.Context, t tenant.ID, actor authority.Chain, opID string) (OperationState, error) {
	var final OperationState
	err := r.cfg.DB.WithTenant(ctx, t, func(ctx context.Context, q store.Tx) error {
		op, err := loadOp(ctx, q, t, opID, true)
		if err != nil {
			return err
		}
		if op.Chain.Requester.ID != actor.Requester.ID {
			return fmt.Errorf("%w: only the requester cancels an operation", ErrDenied)
		}
		ev := cancelRequested(op, actor)
		switch op.State {
		case OpRunning:
			if err := setOperationState(ctx, q, t, opID, OpRunning, OpCancelling); err != nil {
				return err
			}
			if err := r.emit(ctx, q, ev); err != nil {
				return err
			}
			if err := r.settle(ctx, q, t, opID); err != nil {
				return err
			}
			final = OpCancelling
			if cur, err := loadOp(ctx, q, t, opID, false); err == nil {
				final = cur.State
			}
			return nil
		case OpDraft, OpPlanning, OpPlanned, OpAwaitingApproval, OpApproved, OpQueued:
			final = OpCancelled
			return r.cancelUnrun(ctx, q, t, op, ev)
		}
		return fmt.Errorf("%w: operation is %s", ErrConflict, op.State)
	})
	return final, err
}
