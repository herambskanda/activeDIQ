package operation

import (
	"context"
	crand "crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math/rand/v2"
	"sort"
	"strings"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/personal"
	"github.com/skenzeriq/activediq/internal/platform/secret"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// minter is the one step.Minter, taken while this package initialises (rule 2). A second taker in
// the process fails at start-up, and HoldsMinter lets the server boot assert it is this package.
var minter = mustTakeMinter()

func mustTakeMinter() *step.Minter {
	m, err := step.TakeMinter()
	if err != nil {
		panic("operation: the step minter was taken by another package: " + err.Error())
	}
	return m
}

// HoldsMinter reports whether this package holds the step minter. compose/server's boot asserts it.
func HoldsMinter() bool { return minter != nil }

// TxRunner opens a tenant-scoped transaction. *store.DB implements it.
type TxRunner interface {
	WithTenant(ctx context.Context, id tenant.ID, fn func(ctx context.Context, tx store.Tx) error) error
}

// Authorizer decides, over live facts, whether the initiator chain may exercise a permission on a
// target (rule 7). authz implements it with the first endpoint (T-0046). It always evaluates the
// initiator chain, never an approver.
type Authorizer interface {
	FactsQuery(chain authority.Chain, perm authz.Permission, t authority.TargetRef) authority.FactsQuery
	Authorize(ctx context.Context, chain authority.Chain, perm authz.Permission, t authority.TargetRef, f authority.Facts) error
}

// Config wires a Runner. Every field except Facts, Gate, Now, NewID and Component is required.
type Config struct {
	DB       TxRunner
	Audit    audit.Sink
	Authz    Authorizer
	Registry *Registry
	Facts    LiveFacts // nil: authorisation reads no directory facts (Store Actions)
	// TemplateAuthz backs PlanContext.Templates (ADR-0015 D1). nil: every Template check is refused.
	TemplateAuthz TemplateAuthz
	Gate          Gate // nil: the kernel default, PermissionOnly
	Now           func() time.Time
	NewID         func() string
	Component     string
	// SecretAttr says whether a directory attribute name (a plain descr) is a known secret attribute
	// (AG-9). Required: a runner with no list would let a password into the plan and the audit trail, so
	// NewRunner refuses a nil. The kernel cannot import the attribute catalogue; the composition root
	// passes secretattr.IsStatic (and, once the connector supplies it, the schema-driven half).
	SecretAttr func(name string) bool

	// The fields below are used by the persisted Directory path. SubmitDirectory needs Jobs, Keys and
	// Pinner (when an Action writes to AD); the others are optional.

	Jobs        *jobs.Registry   // enqueues the chunk jobs at approved -> queued
	Keys        DEKSource        // seals transient secrets
	Credentials CredentialSource // names the DM-11 credential of a connection for step audit events; required with Pinner
	Pinner      Pinner           // pins one writable DC per naming context (rule 5)
	// Scope answers which objects the requester may touch from the synced inventory, for preauth (P4). A
	// directory Action that names objects is refused without it (fail closed).
	Scope      ScopeReader
	Sites      SiteHints  // optional: AD sites to prefer when pinning (ADM-133); nil: none
	Settings   Settings   // tenant settings read by the kernel hold rules
	Provenance Provenance // the sock-puppet check of rule 8
	Standing   Standing   // approvers still active at execution time; nil refuses every approved write
	Alerts     Alerter
	// Consent is the profile's tenant-consent check (ADR-0009 §7.3); nil for self-hosted, where
	// RequiresTenantConsent is inert. PlatformAudit records PlatformAudit Actions on the platform chain
	// (ADR-0009 §6); a PlatformAudit Action fails closed on a runner without one.
	Consent       ConsentPolicy
	PlatformAudit audit.PlatformSink
	Lease         time.Duration // a step claim's lease; default 2 minutes
	Slots         int           // concurrent writes per (connection, DC); default 4
	// Attempts is the transient-error attempt limit of one step; default 5. Backoff is the base delay.
	Attempts int
	Backoff  time.Duration
	// StallWindow is how long an operation with unclaimed work may make no progress before the sweeper
	// re-drives it; AbandonAfter is how long an unsubmitted plan lives. Defaults 5 minutes and 7 days.
	StallWindow  time.Duration
	AbandonAfter time.Duration
	// SweepEvery is the cadence of operation.sweep (ADR-0005 amendment M2b-F4K P5); default DefaultSweepEvery.
	// A seeded chain (SeedSweep) must use the same value as the running Runner.
	SweepEvery time.Duration
	// PlanTimeout cuts an inline plan (preauth, Plan and the per-target checks); default DefaultPlanTimeout.
	// PlanDeadline is when the sweeper fails a row still planning; default DefaultPlanDeadline. It must
	// exceed the longest a live plan can run by a margin (ADR-0005 amendment M2b-F4K P6).
	PlanTimeout  time.Duration
	PlanDeadline time.Duration

	// OnApplied, when set, is called in the transaction that records a step as applied, with what the step
	// wrote (T-2591: the change history links an observed change to the operation behind it). It sees names
	// only, never a value. An error fails the recording of the step like any other write of that transaction,
	// so a hook returns an error only for a database failure and skips what it cannot use.
	OnApplied func(ctx context.Context, q store.Tx, a AppliedStep) error
}

// AppliedStep is what a directory step wrote, as OnApplied sees it.
type AppliedStep struct {
	Tenant     tenant.ID
	Operation  string
	Item, Step int
	Target     authority.TargetRef
	// Kind is the step's write kind (the plan's Kind) and Attributes the names of the attributes of its
	// diff, in plan order. A secret value is in neither.
	Kind       string
	Attributes []string
	// Values are the non-secret values the step wrote, by Attributes name (a secret change has none).
	// Member-change steps carry the member GUID under the name "~member".
	Values map[string][]string
	// AppliedAt is when the step was recorded as applied, the end of its write window.
	AppliedAt time.Time
	// Requester is the principal the operation was requested by.
	Requester authority.Principal
	// StartedAt is when the step was claimed, which is before the write began. On a recovered re-claim it is
	// the later claim, so a write of an earlier attempt can precede it: that change is then not linked
	// (notRecorded), which fails safe.
	StartedAt time.Time
}

// Runner runs Actions through the pipeline. It is safe for concurrent use.
type Runner struct {
	cfg   Config
	sleep func(time.Duration)
}

// NewRunner validates cfg.
func NewRunner(cfg Config) (*Runner, error) {
	if cfg.DB == nil || cfg.Audit == nil || cfg.Authz == nil || cfg.Registry == nil {
		return nil, fmt.Errorf("%w: runner needs DB, Audit, Authz and Registry", ErrInvalid)
	}
	if cfg.SecretAttr == nil {
		return nil, fmt.Errorf("%w: runner needs SecretAttr, the secret-attribute predicate (AG-9)", ErrInvalid)
	}
	if cfg.Pinner != nil && cfg.Credentials == nil {
		return nil, fmt.Errorf("%w: a runner that writes to a directory needs a CredentialSource", ErrInvalid)
	}
	if cfg.Gate == nil {
		cfg.Gate = PermissionOnly{}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.NewID == nil {
		cfg.NewID = randomID
	}
	if cfg.Component == "" {
		cfg.Component = "operation"
	}
	if cfg.Lease <= 0 {
		cfg.Lease = 2 * time.Minute
	}
	if cfg.Slots <= 0 {
		cfg.Slots = 4
	}
	if cfg.Attempts <= 0 {
		cfg.Attempts = 5
	}
	if cfg.Backoff <= 0 {
		cfg.Backoff = 200 * time.Millisecond
	}
	if cfg.StallWindow <= 0 {
		cfg.StallWindow = 5 * time.Minute
	}
	if cfg.AbandonAfter <= 0 {
		cfg.AbandonAfter = 7 * 24 * time.Hour
	}
	if cfg.SweepEvery <= 0 {
		cfg.SweepEvery = DefaultSweepEvery
	}
	if cfg.PlanTimeout <= 0 {
		cfg.PlanTimeout = DefaultPlanTimeout
	}
	if cfg.PlanDeadline <= 0 {
		cfg.PlanDeadline = DefaultPlanDeadline
	}
	if least := max(cfg.PlanTimeout, planJobTimeout) + planDeadlineMargin; cfg.PlanDeadline < least {
		return nil, fmt.Errorf("%w: PlanDeadline must be at least %s, or a live plan could be failed", ErrInvalid, least)
	}
	rn := &Runner{cfg: cfg, sleep: time.Sleep}
	if cfg.Jobs != nil {
		if err := rn.registerJobs(cfg.Jobs); err != nil {
			return nil, err
		}
	}
	return rn, nil
}

func randomID() string {
	var b [16]byte
	if _, err := crand.Read(b[:]); err != nil {
		panic("operation: no entropy: " + err.Error())
	}
	return hex.EncodeToString(b[:])
}

// Request is one submission.
type Request struct {
	Tenant      tenant.ID
	Actor       authority.Chain
	Action      ActionID
	Input       Input
	Operation   step.OperationID
	FreshStepUp bool // the submitter completed a fresh MFA (TM-D16)
	// Consent is the tenant-owner's co-signature of this plan, for a RequiresTenantConsent Action under a
	// profile that asks for it (ADR-0009 §7.3).
	Consent *TenantConsent
	// Pins are the DCs pinned per naming context for this operation (rule 5), chosen by the caller of
	// the runner, never by an Action.
	Pins authority.Pins
	// DSAs are the pinned DCs' DSA GUIDs per naming context, chosen with Pins.
	DSAs authority.DSAPins

	// The fields below are used by the persisted Directory path (SubmitDirectory).

	// Origin is how the operation started (DM-41); it defaults to "api".
	Origin string
	// MaxObjects is an automation policy's blast-radius limit (DM-60.I3); zero means none.
	MaxObjects int
	// IdempotencyKey de-duplicates a retried submission per (tenant, requester) for 24 hours (rule 4).
	IdempotencyKey string
	// UndoNeededApproval: this is an undo of an operation that itself needed approval (DM-41.I3).
	UndoNeededApproval bool
	// Secrets are transient secret inputs by item number (rule 9). They are sealed into
	// operation_secrets and never appear in the plan, the input, an event or a log.
	Secrets map[int]secret.Secret
	// SecretTTL bounds the secrets' life; zero means 24 hours, and the cap is 72 hours.
	SecretTTL time.Duration

	// Confirmed is what the caller confirmed after reading the preview (SubmitStore, RunStore). A
	// submit whose confirmations differ from what its own plan needs is refused, so a person never
	// consents to a different set than the one applied.
	Confirmed []Confirmation
	// UndoOf is the operation this one undoes; set only by UndoStore.
	UndoOf string
	// LinkRef is the id of the workflow Request this operation resubmits; set only by ResubmitDirectory.
	// An operation that has one is held by the kernel (HoldLinkedRequest) and can never run unapproved.
	LinkRef string
	// RetryOf is the operation whose failed items this one plans again; set only by RetryDirectory, always
	// with LinkRef. Every plan and re-plan keeps only those items (retryFilter).
	RetryOf string
	// JobOrigin names the job that submitted this request; zero means interactive. Nothing persists it
	// yet.
	JobOrigin JobOrigin
}

// JobOrigin identifies the job behind a submitted request, as opposed to Request.Origin, the DM-41
// channel string.
type JobOrigin struct {
	Kind  string
	JobID string
}

// StepResult is the recorded result of one step.
type StepResult struct {
	Key     step.Key
	Outcome Outcome
}

// Result is the result of a run that succeeded.
type Result struct {
	Operation step.OperationID
	PlanHash  string
	NoChange  bool
	Steps     []StepResult
	// State and Hold are set by SubmitStore and UndoStore: the persisted operation's state, and why
	// it waits when Held (awaiting_approval). A held operation has run nothing.
	State OperationState
	Hold  HoldReason
	Held  bool
	// Action is the Action that ran (UndoStore: the family's restore Action).
	Action ActionID
	// Undoes is the operation an UndoStore run undid.
	Undoes string
}

// Record attempts when the outcome of a failed or denied run is recorded (rule 6).
const (
	recordAttempts = 5
	recordBudget   = 30 * time.Second
)

// RunStore runs a Store Action inline: Plan, gate, authorisation, then one transaction holding the
// re-check, Apply, Verify, the state change and the success event. If anything fails, that
// transaction rolls back and the failure or denial is recorded in a fresh one, under the same event
// ID, so it is never lost with the rollback (AG-2). Directory Actions need the claim, reconcile and
// persistence of rule 6 and are refused here with ErrTarget.
func (r *Runner) RunStore(ctx context.Context, req Request) (Result, error) {
	if err := req.Actor.Validate(); err != nil || req.Tenant.IsZero() || req.Operation == "" {
		return Result{}, fmt.Errorf("%w: request needs a tenant, an operation and a requester", ErrInvalid)
	}
	act, ok := r.cfg.Registry.Lookup(req.Action)
	if !ok {
		return Result{}, fmt.Errorf("%w: %q", ErrUnknown, req.Action)
	}
	d := act.Describe()
	if err := storePathTarget(d); err != nil {
		return Result{}, err
	}
	if req.LinkRef != "" {
		return Result{}, fmt.Errorf("%w: a Store action cannot resubmit a request", ErrInvalid)
	}
	// A Store Action's secret input (rule 9) never leaves memory: it is handed to the minted Step of its
	// item and nowhere else, so nothing is sealed or stored for it here. The caller destroys it.
	if (len(req.Secrets) > 0) != d.SecretInput {
		return Result{}, fmt.Errorf("%w: secrets supplied do not match the action's SecretInput", ErrInvalid)
	}
	run := &run{r: r, req: req, act: act, d: d, eventID: r.cfg.NewID()}
	res, err := run.exec(ctx)
	if err == nil {
		return res, nil
	}
	return Result{}, run.recordFailure(ctx, err)
}

type run struct {
	r        *Runner
	req      Request
	act      Action
	d        Descriptor
	eventID  string
	planHash string
	failKey  step.Key
	failTgt  authority.TargetRef
	changes  []audit.Change
	reason   string
	outcome  audit.Outcome
	// persist: SubmitStore. The run writes the operation, its items and steps (rule 3), holds instead of
	// failing ErrHeld, and holds a non-interactive caller's step-up instead of denying it.
	persist bool
	// approval is set when the run applies an approved operation; checked before every mint.
	approval StandingClaim
	// beforeCommit runs in the apply transaction after the last step (UndoStore marks the original undone).
	beforeCommit func(ctx context.Context, tx store.Tx) error
}

func (u *run) denied(reason string, err error) error {
	u.reason, u.outcome = reason, audit.Denied
	return fmt.Errorf("%w: %s: %w", ErrDenied, reason, err)
}

func (u *run) failed(reason string, err error) error {
	var refused *NotUndoableError
	if errors.As(err, &refused) {
		reason = refused.Code // a lost undo race is a refusal, not a persistence failure
	}
	u.reason, u.outcome = reason, audit.Failure
	return fmt.Errorf("%s: %w", reason, err)
}

func (u *run) exec(ctx context.Context) (Result, error) {
	r := u.r
	if !u.req.FreshStepUp && (!u.persist || canStepUp(u.req.Actor)) && u.d.NeedsStepUp(u.req.Input) {
		return Result{}, u.denied("step_up_required", ErrStepUpRequired)
	}
	if err := u.platformReady(); err != nil {
		return Result{}, err
	}
	steps, err := u.planSteps(ctx)
	if err != nil {
		return Result{}, err
	}
	if err := u.checkConsent(ctx); err != nil {
		return Result{}, err
	}
	res := Result{Operation: u.req.Operation, PlanHash: u.planHash}
	if len(steps) == 0 {
		res.NoChange = true
		if u.persist {
			if err := u.persistNoChange(ctx); err != nil {
				return Result{}, err
			}
			res.State = OpNoChange
		}
		return res, nil
	}
	// Authorise every target at Plan on live facts. A refusal fails the whole run.
	for _, sp := range steps {
		u.failTgt = sp.Target
		if _, err := u.authorise(ctx, sp.Target); err != nil {
			return Result{}, err
		}
		if err := u.authoriseAlso(ctx, sp); err != nil {
			return Result{}, err
		}
	}
	if err := u.checkConfirmations(steps); err != nil {
		return Result{}, err
	}
	// Gate: fails closed.
	hold, route, err := u.routeOf(ctx, steps)
	if err != nil {
		return Result{}, u.failed(ReasonGateError, errors.Join(errGate, err))
	}
	switch {
	case route.Kind == RouteDeny:
		return Result{}, u.denied("gate_denied", ErrDenied)
	case route.Kind != RouteAllow && route.Kind != RouteHold:
		return Result{}, u.failed(ReasonGateError, errGate)
	case hold != HoldNone || route.Kind == RouteHold:
		if !u.persist {
			// Without a persisted plan there is nothing for an approval to release (rule 8).
			return Result{}, u.failed("held", ErrHeld)
		}
		hold = recordedHold(hold, route)
		if err := u.persistHeld(ctx, steps, hold, route.Ref); err != nil {
			return Result{}, err
		}
		res.State, res.Hold, res.Held = OpAwaitingApproval, hold, true
		return res, nil
	}
	// Apply: one transaction for every step, so the state change and the success events commit together.
	err = r.alerted(ctx, u.req.Tenant, r.txFor(u.req.Tenant), func(ctx context.Context, tx store.Tx, raise raiser) error {
		res.Steps = res.Steps[:0]
		u.changes = nil
		for i, sp := range steps {
			sr, err := u.applyOne(ctx, tx, i, sp)
			if err != nil {
				return err
			}
			res.Steps = append(res.Steps, sr)
		}
		if u.beforeCommit != nil {
			if err := u.beforeCommit(ctx, tx); err != nil {
				return err
			}
		}
		if u.persist {
			if err := u.persistSucceeded(ctx, tx, steps, res.Steps); err != nil {
				return err
			}
		}
		return u.platformAlert(ctx, tx, raise)
	})
	if err != nil {
		return Result{}, err
	}
	if u.persist {
		res.State = OpSucceeded
	}
	return res, nil
}

// planSteps is Plan in a READ ONLY transaction plus the contract check. A typed refusal (PlanRefusal)
// is a denied attempt carrying the Action's code; any other Plan error is a failed plan.
func (u *run) planSteps(ctx context.Context) ([]StepPlan, error) {
	var steps []StepPlan
	err := u.r.cfg.DB.WithTenant(ctx, u.req.Tenant, func(ctx context.Context, tx store.Tx) error {
		if _, err := tx.Exec(ctx, "SET TRANSACTION READ ONLY"); err != nil {
			return fmt.Errorf("plan transaction: %w", err)
		}
		var perr error
		steps, perr = u.act.Plan(ctx, PlanContext{Tx: tx, Facts: u.pinnedFacts(), Pins: maps.Clone(u.req.Pins), Tenant: u.req.Tenant, Actor: u.req.Actor, Templates: u.r.templateGate(u.req.Actor, u.req.Tenant)}, u.req.Input)
		return perr
	})
	if err != nil {
		var pr *PlanRefusal
		if errors.As(err, &pr) && pr.valid() {
			u.failTgt = pr.Target
			return nil, u.denied(pr.Code, err)
		}
		return nil, u.failed("plan_failed", err)
	}
	if err := u.checkPlan(steps); err != nil {
		return nil, u.failed("plan_invalid", err)
	}
	return steps, nil
}

// routeOf applies the kernel holds (persisted path only) and the gate to a checked plan.
func (u *run) routeOf(ctx context.Context, steps []StepPlan) (HoldReason, Route, error) {
	hold := HoldNone
	if u.persist {
		irrev := false
		if u.r.cfg.Settings != nil {
			var err error
			if irrev, err = u.r.cfg.Settings.ApprovalForIrreversible(ctx); err != nil {
				return HoldNone, Route{}, err
			}
		}
		hold = kernelHold(holdInput{d: u.d, req: u.req, items: len(steps), worst: worst(steps), irrevSetting: irrev})
	} else if u.req.Origin == OriginITSM {
		hold = HoldITSMOrigin // never applied directly: without a persisted plan this is ErrHeld
	}
	route, err := u.r.cfg.Gate.Route(ctx, PlanSummary{Action: u.d, Steps: steps, PlanHash: u.planHash,
		Irreversible: worst(steps) == Irreversible, HoldReason: hold, Origin: u.req.Origin, Requester: u.req.Actor.Requester, LinkRef: u.req.LinkRef,
		Items: len(steps), Tenant: u.req.Tenant, Operation: string(u.req.Operation), Chain: u.req.Actor, Plan: plannedItems(steps)})
	if err != nil {
		return HoldNone, Route{}, err
	}
	return hold, route, nil
}

func (u *run) applyOne(ctx context.Context, tx store.Tx, idx int, sp StepPlan) (StepResult, error) {
	r := u.r
	ctx = u.pinnedFacts().StepCtx(ctx) // Apply, Verify and the re-check read on the handle (M2b-F4K P4c, H5)
	key := step.Key{Operation: u.req.Operation, Item: idx, Step: 0}
	u.failKey, u.failTgt = key, sp.Target
	if err := r.checkStanding(ctx, tx, u.req.Tenant, u.approval); err != nil {
		if errors.Is(err, ErrStandingUnavailable) {
			return StepResult{}, err // a failed lookup is not a denial
		}
		return StepResult{}, u.denied(ReasonApprovalLapsed, err)
	}
	q := r.cfg.Authz.FactsQuery(u.req.Actor, u.d.Permission, sp.Target)
	st, revoke, err := minter.Mint(step.Spec{
		Key: key, Attempt: 1, Actor: u.req.Actor, NC: sp.Target.NC, Pins: u.req.Pins, DSAs: u.req.DSAs, Tx: tx, Query: q,
		Digest: stepDigest(sp), Secret: u.req.Secrets[idx],
		Recheck: func(ctx context.Context, f authority.Facts) error {
			return r.recheck(ctx, u.req.Tenant, u.req.Actor, u.d.Permission, sp.Target, f)
		},
	})
	if err != nil {
		return StepResult{}, u.failed("mint_failed", err)
	}
	defer revoke() // the Step dies when Apply or Verify returns; a smuggled copy is dead
	// The runner, not Action code, runs the Apply-time re-check, on facts read live now.
	facts, err := u.liveFacts(ctx, q, sp.Target)
	if err != nil {
		return StepResult{}, u.denied("facts_unavailable", err)
	}
	if _, err := st.Recheck(ctx, facts); err != nil {
		return StepResult{}, u.denied("denied", err)
	}
	// Rule 7: every further object the step needs authority over is read live now, too.
	if err := u.authoriseAlso(ctx, sp); err != nil {
		return StepResult{}, err
	}
	out, err := u.act.Apply(ctx, st, sp)
	if err != nil {
		return StepResult{}, u.failed("apply_failed", err)
	}
	v, err := u.act.Verify(ctx, st, sp, out)
	v.Reason = cleanReason(v.Reason)
	if err != nil {
		return StepResult{}, u.failed("verify_error", err)
	}
	if !v.OK {
		return StepResult{}, u.failed("verify_failed", fmt.Errorf("%w: %s", ErrVerify, v.Reason))
	}
	ev := u.event(audit.Success, "applied", key, sp.Target)
	ev.Changes = changesOf(sp.Target, sp.Diff)
	if u.req.UndoOf != "" {
		ev.Details = detail("undoes", u.req.UndoOf)
	}
	if idx > 0 {
		ev.ID = u.eventID + fmt.Sprintf("-%d", idx)
	}
	if u.d.PlatformAudit {
		ev.Details = mergeDetails(ev.Details, alertDetails(SeverityHigh, ReasonPlatformAction))
	}
	if err := u.appendBoth(ctx, tx, ev); err != nil {
		return StepResult{}, u.failed("audit_failed", err)
	}
	return StepResult{Key: key, Outcome: out}, nil
}

func (r *Runner) recheck(ctx context.Context, t tenant.ID, chain authority.Chain, perm authz.Permission, tr authority.TargetRef, f authority.Facts) error {
	if f.Tier0 {
		return fmt.Errorf("%w: tier0 target", authority.ErrDenied) // no role touches tier0 (rule 7)
	}
	return r.cfg.Authz.Authorize(authority.WithTenant(ctx, t.String()), chain, perm, tr, f)
}

// liveFacts reads the facts for one target on the operation's pins (rule 5), so the gate and the
// write agree on the DC. An AD target whose NC has no pin is refused rather than read unpinned.
func (u *run) liveFacts(ctx context.Context, q authority.FactsQuery, t authority.TargetRef) (authority.Facts, error) {
	q.Target = t
	return u.pinnedFacts().Facts(ctx, q)
}

func (u *run) pinnedFacts() Pinned {
	if u.d.Target == TargetStore {
		return u.r.storePinned(u.req.Tenant)
	}
	return u.r.pinnedOf(u.d, u.req.Tenant, u.req.Pins, u.req.DSAs, false)
}

// authoriseAlso authorises the objects an AlsoAuthorizer Action names besides the step's target.
func (u *run) authoriseAlso(ctx context.Context, sp StepPlan) error {
	aa, ok := u.act.(AlsoAuthorizer)
	if !ok {
		return nil
	}
	for _, x := range aa.AlsoAuthorize(sp) {
		u.failTgt = x
		if _, err := u.authorise(ctx, x); err != nil {
			return err
		}
	}
	u.failTgt = sp.Target
	return nil
}

func (u *run) authorise(ctx context.Context, t authority.TargetRef) (authority.Facts, error) {
	q := u.r.cfg.Authz.FactsQuery(u.req.Actor, u.d.Permission, t)
	f, err := u.liveFacts(ctx, q, t)
	if err != nil {
		return f, u.denied("facts_unavailable", err)
	}
	if err := u.r.recheck(u.pinnedFacts().StepCtx(ctx), u.req.Tenant, u.req.Actor, u.d.Permission, t, f); err != nil {
		return f, u.denied("denied", err)
	}
	return f, nil
}

// diffAttrName is the directory attribute a Diff label names. The write-change digest labels an edit
// "<op>:<attribute>" (set, clear, add, remove) and a create's control fields "~<name>"
// (internal/directory/writechange); the attribute is the part after the prefix. Anything else is the
// label itself, so a spelled-out alias such as an OID or ";binary" still fails the plain-name check.
func diffAttrName(label string) string {
	if rest, ok := strings.CutPrefix(label, "~"); ok {
		return rest
	}
	for _, p := range []string{"set:", "clear:", "add:", "remove:"} {
		if rest, ok := strings.CutPrefix(label, p); ok {
			return rest
		}
	}
	return label
}

// checkPlan enforces the contract on what Plan returned and computes the plan hash.
func (u *run) checkPlan(steps []StepPlan) error {
	for i := range steps {
		sp := &steps[i]
		if sp.Kind == "" || sp.Reversibility.rank() < 0 || sp.Reversibility.rank() > u.d.Reversibility.rank() {
			return fmt.Errorf("%w: step %d of %q has no kind or a reversibility class beyond the descriptor's", ErrInvalid, i, u.d.ID)
		}
		if u.d.TargetClass != "" && sp.Target.Class != u.d.TargetClass {
			return fmt.Errorf("%w: step %d of %q targets class %q, the descriptor declares %q", ErrInvalid, i, u.d.ID, sp.Target.Class, u.d.TargetClass)
		}
		if sp.KindOnly && len(sp.Diff) > 0 {
			return fmt.Errorf("%w: step %d of %q is marked KindOnly but plans attributes", ErrInvalid, i, u.d.ID)
		}
		for j := range sp.Diff {
			// The directory accepts aliases of one attribute (its OID, "name;binary", padded names), so the
			// list check below is only sound for a plain name. Refuse every other spelling, Secret or not.
			attr := diffAttrName(sp.Diff[j].Attribute)
			if !secret.IsPlainAttrName(attr) {
				return fmt.Errorf("%w: step %d of %q plans a change to attribute %q, which is not a plain attribute name", ErrInvalid, i, u.d.ID, sp.Diff[j].Attribute)
			}
			// Fail closed: a known secret attribute must be declared Secret by the Action author. Redacting
			// it silently here would hide the mistake and leave the next code path to leak the value.
			if !sp.Diff[j].Secret && u.r.cfg.SecretAttr(attr) {
				return fmt.Errorf("%w: step %d of %q plans a change to secret attribute %q without Secret set", ErrInvalid, i, u.d.ID, sp.Diff[j].Attribute)
			}
			if sp.Diff[j].Secret { // a secret value is never held in a plan, diff or event
				sp.Diff[j].Before, sp.Diff[j].After = nil, nil
			}
		}
	}
	sort.SliceStable(steps, func(i, j int) bool { return steps[i].Phase < steps[j].Phase })
	// No planner sets the plan's step-up flag yet: single Actions never do.
	hash, err := PlanHashOf(u.d, steps, false)
	if err != nil {
		return err
	}
	u.planHash = hash
	return nil
}

func worst(steps []StepPlan) Reversibility {
	w := Reversible
	for _, s := range steps {
		if s.Reversibility.rank() > w.rank() {
			w = s.Reversibility
		}
	}
	return w
}

func stepDigest(sp StepPlan) step.Digest {
	attrs := make([]step.Attr, 0, len(sp.Diff))
	for _, c := range sp.Diff {
		attrs = append(attrs, step.Attr{Name: c.Attribute, Values: c.After, Secret: c.Secret})
	}
	return step.Compute(sp.Kind, sp.Target, attrs)
}

func changesOf(t authority.TargetRef, cs []Change) []audit.Change {
	subject, _ := personal.DirSubject(t.Connection, t.GUID) // empty when the target is not a directory object
	out := make([]audit.Change, len(cs))
	for i, c := range cs {
		out[i] = audit.Change{Subject: subject, Attribute: c.Attribute, Before: c.Before, After: c.After, Secret: c.Secret}
	}
	return out
}

func (u *run) event(o audit.Outcome, reason string, key step.Key, t authority.TargetRef) audit.Event {
	return audit.Event{
		ID: u.eventID, Kind: u.d.AuditKind, At: u.r.cfg.Now(), Actor: u.req.Actor, Target: t, Key: key,
		Component: u.r.cfg.Component, Outcome: o, Reason: reason, PlanHash: u.planHash,
	}
}

// recordFailure writes the failure or denial event in a fresh transaction, because the business
// transaction rolled back (rule 6). It retries a bounded number of times under the same event ID.
// It returns the original error, joined with ErrRecord when the event could not be recorded.
func (u *run) recordFailure(ctx context.Context, cause error) error {
	if u.outcome == "" { // an error that was not classified is still a failure
		u.outcome, u.reason = audit.Failure, "failed"
	}
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), recordBudget)
	defer cancel()
	ev := u.event(u.outcome, u.reason, u.failKey, u.failTgt)
	gate := u.reason == ReasonGateError
	if gate {
		ev.Details = alertDetails(SeverityHigh, ReasonGateError)
	}
	var last error
	for attempt := 0; attempt < recordAttempts; attempt++ {
		last = u.r.alerted(rctx, u.req.Tenant, u.r.txFor(u.req.Tenant), func(ctx context.Context, tx store.Tx, raise raiser) error {
			if err := u.appendBoth(ctx, tx, ev); err != nil || !gate {
				return err
			}
			return raise(ctx, tx, u.r.gateAlert(u.req.Tenant, string(u.req.Operation)))
		})
		if last == nil {
			return cause
		}
		if rctx.Err() != nil {
			break
		}
		u.r.sleep(time.Duration(rand.Int64N(int64(50*time.Millisecond)<<attempt)) + time.Millisecond)
	}
	slog.ErrorContext(rctx, "audit.record_failed", "kind", string(ev.Kind), "operation", string(u.req.Operation),
		"principal", string(u.req.Actor.Requester.ID), "target", u.failTgt.GUID, "outcome", string(u.outcome), "reason", u.reason)
	return errors.Join(cause, fmt.Errorf("%w: %w", ErrRecord, last))
}
