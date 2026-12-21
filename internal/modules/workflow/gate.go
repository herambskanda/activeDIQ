package workflow

// The approval gate (EP-4, rule 8): Route picks the published definition that governs a planned
// operation, and OnHeld records its Request in the transaction that holds it. Everything this gate
// cannot evaluate is an error, never an allow.

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/skenzeriq/activediq/internal/modules/workflow/definitions"
	"github.com/skenzeriq/activediq/internal/modules/workflow/defstore"
	"github.com/skenzeriq/activediq/internal/modules/workflow/requests"
	"github.com/skenzeriq/activediq/internal/modules/workflow/store"
	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	dbstore "github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

var (
	errGateUnsupported = errors.New("workflow gate: the governing definition uses a criterion or assignee that is not supported yet")
	errGateNoRoute     = errors.New("workflow gate: no routed definition for this request")
	errGateNoAudit     = errors.New("workflow gate: no audit sink to record a resubmission")
	errGateStoreHold   = errors.New("workflow gate: a definition governs this store operation, and a request cannot release one")
)

// firstStage is the stage number of a Request's first stage; stages count from 1.
const firstStage = 1

// routedTTL is how long a routed definition waits for its hold, which the same kernel call makes.
const routedTTL = 5 * time.Minute

type routedDef struct {
	def   definitions.Published
	store bool // the Action targets the Store
	at    time.Time
}

// Gate is the workflow module's operation.Gate, HoldObserver and SpentObserver.
type Gate struct {
	// published reads the tenant's switch and, when it is on, its published definitions.
	published func(ctx context.Context, t tenant.ID) (bool, []definitions.Published, error)
	// routed carries the definition Route chose to OnHeld, which is not told the item count and so
	// cannot match again. A miss fails the hold. A preview, direct run, kept approval or conflict never
	// reaches OnHeld, so entries also expire.
	mu     sync.Mutex
	routed map[string]routedDef // by tenant + ref
	swept  time.Time
	now    func() time.Time // nil is time.Now
	// audit records a resubmission in the hold transaction, so a Request that cannot be audited is never
	// queued. nil refuses to hold a resubmission.
	audit audit.Sink
}

func (g *Gate) clock() time.Time {
	if g.now != nil {
		return g.now()
	}
	return time.Now()
}

// remember keeps v for the hold of key, and drops the entries no hold came for.
func (g *Gate) remember(key string, v routedDef) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.clock()
	if now.Sub(g.swept) >= routedTTL {
		for k, v := range g.routed {
			if now.Sub(v.at) >= routedTTL {
				delete(g.routed, k)
			}
		}
		g.swept = now
	}
	if g.routed == nil {
		g.routed = map[string]routedDef{}
	}
	v.at = now
	g.routed[key] = v
}

func (g *Gate) take(key string) (routedDef, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	v, ok := g.routed[key]
	delete(g.routed, key)
	return v, ok
}

var (
	_ operation.Gate            = (*Gate)(nil)
	_ operation.HoldObserver    = (*Gate)(nil)
	_ operation.SpentObserver   = (*Gate)(nil)
	_ operation.RequestDeciders = (*Gate)(nil)
)

// NewGate builds the gate over the module's database.
func NewGate(db *dbstore.DB, sink audit.Sink) *Gate {
	return &Gate{audit: sink, published: func(ctx context.Context, t tenant.ID) (on bool, defs []definitions.Published, err error) {
		err = db.WithTenant(ctx, t, func(ctx context.Context, tx dbstore.Tx) error {
			if on, err = store.Enabled(ctx, tx, t.String()); err != nil || !on {
				return err
			}
			defs, err = defstore.ListPublished(ctx, tx, t.String())
			return err
		})
		return on, defs, err
	}}
}

// ID implements operation.Gate.
func (*Gate) ID() operation.GateID { return operation.GateID(ModuleID) }

// Route implements operation.Gate. It allows when workflows are off or no definition matches.
func (g *Gate) Route(ctx context.Context, p operation.PlanSummary) (operation.Route, error) {
	allow := operation.Route{Kind: operation.RouteAllow}
	on, published, err := g.published(ctx, p.Tenant)
	if err != nil {
		return operation.Route{}, fmt.Errorf("workflow gate: %w", err)
	}
	if !on {
		return orDeny(p, allow), nil
	}
	def, ok, err := governing(published, definitions.Subject{Action: string(p.Action.ID), Origin: p.Origin,
		HoldReason: p.HoldReason, Items: p.Items})
	if err != nil || !ok {
		if err != nil {
			return operation.Route{}, err
		}
		return orDeny(p, allow), nil
	}
	ref := requestRef(p.Tenant, p.Operation)
	g.remember(p.Tenant.String()+ref, routedDef{def: def, store: p.Action.Target == operation.TargetStore})
	return operation.Route{Kind: operation.RouteHold, Ref: ref}, nil
}

// orDeny is the answer when no definition governs the plan: allow, except for a resubmission, which is
// never run unapproved. The kernel holds it as well; the gate refuses it so no Request-less hold remains.
func orDeny(p operation.PlanSummary, allow operation.Route) operation.Route {
	if p.LinkRef != "" {
		return operation.Route{Kind: operation.RouteDeny, Reason: "no_workflow_covers"}
	}
	return allow
}

// governing is definitions.Match for a subject whose scopes and requester roles and groups are not
// worked out. Those criteria are set aside to find which definition would win; if the winner has any
// of them, or an assignee that cannot be resolved, the answer is unknown and so an error.
func governing(published []definitions.Published, s definitions.Subject) (definitions.Published, bool, error) {
	open := make([]definitions.Published, len(published))
	for i, p := range published {
		p.AppliesTo.Scopes, p.AppliesTo.RequesterRoles, p.AppliesTo.RequesterGroups = nil, nil, nil
		open[i] = p
	}
	best, ok := definitions.Match(open, s)
	if !ok {
		return definitions.Published{}, false, nil
	}
	i := slices.IndexFunc(published, func(p definitions.Published) bool { return p.ID == best.ID && p.Version == best.Version })
	def := published[i]
	a := def.AppliesTo
	if len(a.Scopes) > 0 || len(a.RequesterRoles) > 0 || len(a.RequesterGroups) > 0 || !supportedStages(def.Stages) {
		return definitions.Published{}, false, fmt.Errorf("%w: definition %s version %d", errGateUnsupported, def.ID, def.Version)
	}
	return def, true, nil
}

func supportedStages(stages []definitions.Stage) bool {
	if len(stages) == 0 || stages[0].Kind == definitions.StageExecute {
		return false
	}
	for _, s := range stages {
		if len(s.Assignees) == 0 || slices.ContainsFunc(s.Assignees, func(a definitions.Assignee) bool {
			return a.Kind != definitions.AssigneeAccount || a.ID == ""
		}) {
			return false
		}
	}
	return true
}

// requestRef is the Request id of an operation: the same operation always has the same one.
func requestRef(t tenant.ID, op string) string {
	h := sha256.Sum256([]byte("workflow-request\x00" + t.String() + "\x00" + op))
	b := h[:16]
	b[6] = b[6]&0x0f | 0x80 // version 8
	b[8] = b[8]&0x3f | 0x80 // variant
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

// firstStageOf is where a Request starts under def, and who decides there. The requester is left out:
// nobody decides their own request.
func firstStageOf(def definitions.Published, requester string) (requests.State, []string, []byte, error) {
	if !supportedStages(def.Stages) {
		return "", nil, nil, errGateUnsupported
	}
	state := requests.StateInApproval
	if def.Stages[0].Kind == definitions.StageReview {
		state = requests.StateInReview
	}
	var who []string
	reasons := map[string]string{}
	for _, a := range def.Stages[0].Assignees {
		if a.ID != requester && !slices.Contains(who, a.ID) {
			who = append(who, a.ID)
			reasons[a.ID] = "account"
		}
	}
	if len(who) == 0 {
		return "", nil, nil, fmt.Errorf("%w: the only assignee is the requester", errGateUnsupported)
	}
	raw, err := definitions.Encode(reasons)
	if err != nil {
		return "", nil, nil, err
	}
	return state, who, raw, nil
}

// OnHeld implements operation.HoldObserver. The first hold opens the Request; a later one (a re-plan)
// takes the same Request back to its first stage with the new plan hash, under its pinned definition.
func (g *Gate) OnHeld(ctx context.Context, tx dbstore.Tx, op operation.HeldOperation, ref string) error {
	tid := op.Tenant.String()
	v, routed := g.take(op.Tenant.String() + ref)
	// A Request releases through ApproveRequest, which queues chunk jobs; a Store operation applies in
	// one transaction. So it is not held under one: failing here rolls the hold back.
	if v.store {
		return errGateStoreHold
	}
	def := v.def
	have, found, err := store.ForOperation(ctx, tx, tid, op.Operation)
	if err != nil {
		return err
	}
	if found {
		if have.ID != ref {
			return fmt.Errorf("workflow gate: operation has another request")
		}
		def, err := defstore.Pinned(ctx, tx, tid, have.DefinitionID, have.DefinitionVersion)
		if err != nil {
			return err
		}
		state, who, reasons, err := firstStageOf(def, have.RequesterID)
		if err != nil {
			return err
		}
		return store.Rehold(ctx, tx, tid, store.Held{ID: ref, To: state, Stage: firstStage, PlanHash: op.PlanHash,
			Assignees: who, Reasons: reasons})
	}
	if !routed {
		return errGateNoRoute
	}
	requester := string(op.Chain.Requester.ID)
	state, who, reasons, err := firstStageOf(def, requester)
	if err != nil {
		return err
	}
	var due *time.Time
	if def.ExpireAfterSeconds > 0 {
		d := time.Now().Add(time.Duration(def.ExpireAfterSeconds) * time.Second)
		due = &d
	}
	if _, _, err := store.Create(ctx, tx, tid, store.NewRequest{ID: ref, OperationID: op.Operation, ActionID: string(op.Action),
		RequesterID: requester, DefinitionID: def.ID, DefinitionVersion: def.Version, PlanHash: op.PlanHash, DueAt: due,
		CurrentAssignees: who, AssigneeReasons: reasons, PreviousRequestID: op.LinkRef}); err != nil {
		return err
	}
	if op.LinkRef != "" {
		if g.audit == nil {
			return errGateNoAudit
		}
		kind := kindResubmitted
		if op.RetryOf != "" {
			kind = kindRetried
		}
		if err := g.audit.Append(ctx, tx, againEvent(kind, op.Chain, op.LinkRef, ref, op.Operation, op.Items, audit.Success, "")); err != nil {
			return fmt.Errorf("workflow gate: audit linked request: %w", err)
		}
	}
	return store.MoveTo(ctx, tx, tid, store.Move{ID: ref, Version: 1, To: state, Stage: firstStage})
}

// ApproveDeciders implements operation.RequestDeciders.
func (*Gate) ApproveDeciders(ctx context.Context, tx dbstore.Tx, tenant, request, operation, planHash string) ([]string, error) {
	return store.ApproveDeciders(ctx, tx, tenant, request, operation, planHash)
}

// OnSpent implements operation.SpentObserver.
func (*Gate) OnSpent(ctx context.Context, tx dbstore.Tx, t tenant.ID, opID, ref string, revision int) error {
	return store.Spend(ctx, tx, t.String(), opID, ref, revision)
}
