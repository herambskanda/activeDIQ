package definitions

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
)

// Finding codes of a publish review.
const (
	FindingShape                = "invalid_definition"
	FindingLimit                = "limit_exceeded"
	FindingUnknownAction        = "unknown_action"
	FindingNoAccount            = "no_account_in_scope"
	FindingNoFallback           = "dynamic_assignee_without_fallback"
	FindingOrderClash           = "order_clash"
	FindingLockOut              = "no_tenant_owner_fallback"
	FindingKernelHold           = "final_stage_cannot_release_kernel_hold"
	FindingNonPerson            = "assignee_not_a_person"
	FindingItsmRequesterManager = "manager_of_requester_for_itsm"
	FindingManagersNoAccount    = "managers_without_account" // warning
	FindingHelpdeskAction       = "matches_helpdesk_action"  // warning
	FindingPartialHolds         = "hold_reasons_incomplete"
	FindingUnknownReference     = "unknown_scope_role_or_group"
	FindingAnyQuorumManager     = "any_quorum_for_target_managers"
	FindingHoldsNotGoverned     = "kernel_holds_not_governed" // warning
)

// Limits of one definition.
const (
	maxReviewStages   = 5
	maxApprovalStages = 5
	maxListEntries    = 50
	maxName           = 200
	maxOrder          = 1_000_000
	maxMinItems       = 20_000
)

const (
	originITSM       = "itsm"        // M2d-F4 adds the kernel constant
	holdItsmOrigin   = "itsm_origin" // released by the workflow basis, so not a kernel hold for FR-07
	definitionPrefix = "workflow.definition."
)

var knownOrigins = []string{
	operation.OriginConsole, operation.OriginAPI, operation.OriginCSV, operation.OriginWorkflow,
	operation.OriginAutomation, operation.OriginReport, operation.OriginUndo, operation.OriginMigration, originITSM,
}

var knownHolds = []operation.HoldReason{
	operation.HoldBlastRadius, operation.HoldIrreversible, operation.HoldStepUp, operation.HoldUndoNeededAppr,
}

// kernelHeld reports whether the kernel, not a gate, owns the hold. A reason this code does not know
// counts as the kernel's. A resubmission's hold (linked_request) is released by its own Request, like an
// ITSM origin, so it does not need a definition that releases kernel holds.
func kernelHeld(r operation.HoldReason) bool {
	return r != operation.HoldNone && r != operation.HoldGate && r != holdItsmOrigin && r != operation.HoldLinkedRequest
}

// Finding is one result of a publish review. Stage counts from 1; 0 is the definition as a whole.
type Finding struct {
	Code    string
	Stage   int
	Refusal bool
	Count   int
	Sample  []string
}

// Account is one account a static assignee resolves to.
type Account struct {
	ID   string
	Kind authority.PrincipalKind
}

// Env is what a publish review looks up. Every error fails the review.
type Env interface {
	// KnownAction reports whether the Action id is registered.
	KnownAction(ctx context.Context, id string) (bool, error)
	// Scope, Role and Group return the canonical form, as Subject carries it, of an existing
	// requester criterion or target scope; false when there is none.
	Scope(ctx context.Context, s Scope) (Scope, bool, error)
	Role(ctx context.Context, id string) (string, bool, error)
	Group(ctx context.Context, id string) (string, bool, error)
	// Resolve returns the enabled accounts in scope that a static assignee stands for.
	Resolve(ctx context.Context, a Assignee) ([]Account, error)
	// MayApprove reports whether the account holds operation.approve over everything t can select.
	MayApprove(ctx context.Context, account string, t AppliesTo) (bool, error)
	// ManagersWithoutAccount counts the managers in scope who have no account, with a sample.
	ManagersWithoutAccount(ctx context.Context, t AppliesTo) (int, []string, error)
}

// Draft is the draft under review at one revision.
type Draft struct {
	ID       string
	Revision int
	Definition
}

// Validated is a draft that passed the review. Only Validate makes a usable one, and the store
// publishes exactly its body at exactly its revision.
type Validated struct {
	id       string
	revision int
	def      Definition
	body     []byte
	releases bool
}

// ID is the definition id.
func (v Validated) ID() string { return v.id }

// Revision is the draft revision that was reviewed.
func (v Validated) Revision() int { return v.revision }

// Definition is the reviewed definition.
func (v Validated) Definition() Definition { return v.def }

// Body is the reviewed body as stored.
func (v Validated) Body() []byte { return slices.Clone(v.body) }

// ReleasesHolds reports whether the final stage can release a kernel hold.
func (v Validated) ReleasesHolds() bool { return v.releases }

// ErrRefused is returned by Validate when a finding refuses publication.
var ErrRefused = errors.New("workflow definition: publish refused")

// Validate reviews a draft against the other published definitions (FR-07). It returns every
// finding; with any refusal the error is ErrRefused and the Validated is unusable.
func Validate(ctx context.Context, d Draft, published []Published, env Env) (Validated, []Finding, error) {
	// Work on a private copy, so a caller cannot change what was reviewed.
	body, err := Encode(d.Definition)
	if err != nil {
		return Validated{}, nil, fmt.Errorf("workflow definition: encode: %w", err)
	}
	def, err := Decode(body)
	if err != nil {
		return Validated{}, nil, err
	}
	r := &review{env: env, def: def}
	r.shape()
	// The lookups assume a well-formed definition.
	if len(r.findings) == 0 {
		if err := r.lookups(ctx, d.ID, published); err != nil {
			return Validated{}, nil, fmt.Errorf("workflow definition: review: %w", err)
		}
	}
	if slices.ContainsFunc(r.findings, func(f Finding) bool { return f.Refusal }) {
		return Validated{}, r.findings, ErrRefused
	}
	// The lookups put scopes, roles and groups into canonical form.
	if body, err = Encode(r.def); err != nil {
		return Validated{}, nil, fmt.Errorf("workflow definition: encode: %w", err)
	}
	return Validated{id: d.ID, revision: d.Revision, def: r.def, body: body, releases: r.releases}, r.findings, nil
}

type review struct {
	env      Env
	def      Definition
	findings []Finding
	releases bool
}

func (r *review) refuse(code string, stage int) {
	f := Finding{Code: code, Stage: stage, Refusal: true}
	if !slices.ContainsFunc(r.findings, func(g Finding) bool { return g.Code == code && g.Stage == stage }) {
		r.findings = append(r.findings, f)
	}
}

func (r *review) shape() {
	d, t := r.def, r.def.AppliesTo
	if strings.TrimSpace(d.Name) == "" || len(d.Name) > maxName || d.Order < 0 || d.Order > maxOrder {
		r.refuse(FindingShape, 0)
	}
	expiry := time.Duration(d.ExpireAfterSeconds)
	if d.ExpireAfterSeconds < int64(MinExpiry/time.Second) || expiry > MaxExpiry/time.Second {
		r.refuse(FindingLimit, 0)
	}
	if t.MinItems < 0 || t.MinItems > maxMinItems {
		r.refuse(FindingLimit, 0)
	}
	for _, list := range [][]string{t.Actions, t.RequesterRoles, t.RequesterGroups} {
		if slices.Contains(list, "") {
			r.refuse(FindingShape, 0)
		}
	}
	for _, o := range t.Origins {
		if !slices.Contains(knownOrigins, o) {
			r.refuse(FindingShape, 0)
		}
	}
	for _, h := range t.HoldReasons {
		if !slices.Contains(knownHolds, h) {
			r.refuse(FindingShape, 0)
		}
	}
	named := 0
	for _, h := range knownHolds {
		if slices.Contains(t.HoldReasons, h) {
			named++
		}
	}
	if named > 0 && named < len(knownHolds) {
		r.refuse(FindingPartialHolds, 0)
	}
	for _, s := range t.Scopes {
		object := s.Kind == ScopeOU || s.Kind == ScopeGroup
		if (!object && s.Kind != ScopeConnection) || s.Connection == "" || object != (s.Object != "") {
			r.refuse(FindingShape, 0)
		}
	}
	r.stages()
}

func (r *review) stages() {
	rank := map[StageKind]int{StageReview: 1, StageApproval: 2, StageExecute: 3}
	count := map[StageKind]int{}
	last := 0
	for i, s := range r.def.Stages {
		n := i + 1
		if rank[s.Kind] == 0 || rank[s.Kind] < last || (s.Quorum != QuorumAny && s.Quorum != QuorumAll) {
			r.refuse(FindingShape, n)
		}
		last = max(last, rank[s.Kind])
		count[s.Kind]++
		if len(s.Assignees) == 0 || len(s.Assignees) > maxListEntries || len(s.Fallback) > maxListEntries {
			r.refuse(FindingLimit, n)
		}
		for _, a := range s.Assignees {
			if !wellFormed(a) {
				r.refuse(FindingShape, n)
			}
			if a.Dynamic() && len(s.Fallback) == 0 {
				r.refuse(FindingNoFallback, n)
			}
			if a.Kind == AssigneeManagerOfRequester && slices.Contains(r.def.AppliesTo.Origins, originITSM) {
				r.refuse(FindingItsmRequesterManager, n)
			}
		}
		// One manager of many cannot decide for all the targets (FR-10).
		if s.Quorum == QuorumAny && slices.ContainsFunc(s.Assignees, func(a Assignee) bool { return a.Kind == AssigneeManagerOfTarget }) {
			r.refuse(FindingAnyQuorumManager, n)
		}
		for _, a := range s.Fallback {
			if !wellFormed(a) || a.Dynamic() {
				r.refuse(FindingShape, n)
			}
		}
	}
	if count[StageReview] > maxReviewStages || count[StageApproval] < 1 || count[StageApproval] > maxApprovalStages ||
		count[StageExecute] > 1 {
		r.refuse(FindingLimit, 0)
	}
}

func wellFormed(a Assignee) bool {
	switch a.Kind {
	case AssigneeAccount, AssigneeRole:
		return a.ID != "" && a.Connection == ""
	case AssigneeGroup:
		return a.ID != "" && a.Connection != ""
	case AssigneeManagerOfTarget, AssigneeManagerOfRequester:
		return a.ID == "" && a.Connection == ""
	default:
		return false
	}
}

func (r *review) lookups(ctx context.Context, id string, published []Published) error {
	t := r.def.AppliesTo
	for _, a := range t.Actions {
		known, err := r.env.KnownAction(ctx, a)
		if err != nil {
			return err
		}
		if !known {
			r.refuse(FindingUnknownAction, 0)
		}
	}
	for _, p := range published {
		if p.ID != id && p.Order == r.def.Order {
			r.refuse(FindingOrderClash, 0)
		}
	}
	if err := r.references(ctx); err != nil {
		return err
	}
	governsDefinitions := len(t.Actions) == 0 ||
		slices.ContainsFunc(t.Actions, func(a string) bool { return strings.HasPrefix(a, definitionPrefix) })
	dynamic := false
	for i, s := range r.def.Stages {
		n := i + 1
		var static, fallback []Account
		isDynamic := false
		for _, a := range s.Assignees {
			if a.Dynamic() {
				isDynamic, dynamic = true, true
				continue
			}
			got, err := r.accounts(ctx, a, n)
			if err != nil {
				return err
			}
			static = append(static, got...)
		}
		owners := 0
		for _, a := range s.Fallback {
			got, err := r.accounts(ctx, a, n)
			if err != nil {
				return err
			}
			fallback = append(fallback, got...)
			if a == (Assignee{Kind: AssigneeRole, ID: rbac.TenantOwnerRole}) {
				owners = len(got)
			}
		}
		if governsDefinitions && owners == 0 {
			r.refuse(FindingLockOut, n)
		}
		if (!isDynamic && len(static) == 0) || (isDynamic && len(fallback) == 0) {
			r.refuse(FindingNoAccount, n)
		}
		if i == len(r.def.Stages)-1 {
			// Whether a manager holds operation.approve is unknown until a Request names one.
			released, err := r.mayRelease(ctx, append(static, fallback...), isDynamic)
			if err != nil {
				return err
			}
			r.releases = released
		}
	}
	if !r.releases {
		switch {
		// A held operation must never fall from several levels to the kernel's one approval.
		case len(t.HoldReasons) > 0 || len(r.def.Stages) > 1 || slices.ContainsFunc(r.def.Stages, needsSeveral):
			r.refuse(FindingKernelHold, len(r.def.Stages))
		default:
			r.findings = append(r.findings, Finding{Code: FindingHoldsNotGoverned})
		}
	}
	return r.warnings(ctx, dynamic)
}

// needsSeveral reports a quorum of all assignees. The one exception is a stage held by the targets'
// managers alone, where "all" means each item has its own single approver (and "any" is refused).
func needsSeveral(s Stage) bool {
	return s.Quorum == QuorumAll && (len(s.Assignees) != 1 || s.Assignees[0].Kind != AssigneeManagerOfTarget)
}

func (r *review) mayRelease(ctx context.Context, accounts []Account, dynamic bool) (bool, error) {
	if dynamic || len(accounts) == 0 {
		return false, nil
	}
	for _, acc := range accounts {
		ok, err := r.env.MayApprove(ctx, acc.ID, r.def.AppliesTo)
		if err != nil || !ok {
			return false, err
		}
	}
	return true, nil
}

// references replaces every scope, requester role and requester group by its canonical form and
// refuses one that does not exist: it would match nothing, and the gate would then allow.
func (r *review) references(ctx context.Context) error {
	t := &r.def.AppliesTo
	for i, s := range t.Scopes {
		got, ok, err := r.env.Scope(ctx, s)
		if err != nil {
			return err
		}
		if !ok {
			r.refuse(FindingUnknownReference, 0)
			continue
		}
		t.Scopes[i] = got
	}
	for _, list := range []struct {
		ids  []string
		find func(context.Context, string) (string, bool, error)
	}{{t.RequesterRoles, r.env.Role}, {t.RequesterGroups, r.env.Group}} {
		for i, id := range list.ids {
			got, ok, err := list.find(ctx, id)
			if err != nil {
				return err
			}
			if !ok {
				r.refuse(FindingUnknownReference, 0)
				continue
			}
			list.ids[i] = got
		}
	}
	return nil
}

// accounts resolves one static assignee and refuses a non-person.
func (r *review) accounts(ctx context.Context, a Assignee, stage int) ([]Account, error) {
	got, err := r.env.Resolve(ctx, a)
	if err != nil {
		return nil, err
	}
	for _, acc := range got {
		if acc.Kind != authority.Human && acc.Kind != authority.DirectoryUser {
			r.refuse(FindingNonPerson, stage)
		}
	}
	return got, nil
}

func (r *review) warnings(ctx context.Context, dynamic bool) error {
	t := r.def.AppliesTo
	if dynamic {
		n, sample, err := r.env.ManagersWithoutAccount(ctx, t)
		if err != nil {
			return err
		}
		if n > 0 {
			r.findings = append(r.findings, Finding{Code: FindingManagersNoAccount, Count: n, Sample: sample})
		}
	}
	if len(t.Actions) == 0 || slices.Contains(t.Actions, "ad.user.resetPassword") || slices.Contains(t.Actions, "ad.user.unlock") {
		r.findings = append(r.findings, Finding{Code: FindingHelpdeskAction})
	}
	return nil
}
