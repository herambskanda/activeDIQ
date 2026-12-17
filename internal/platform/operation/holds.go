package operation

import (
	"context"
	"errors"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// HoldReason is why the kernel holds an operation for approval (rule 8). Kernel holds come first and
// cannot be skipped; the registered gate only chooses how the approval is collected.
type HoldReason string

// Hold reasons. HoldGate is a hold requested by the registered gate itself.
const (
	HoldNone           HoldReason = ""
	HoldBlastRadius    HoldReason = "blast_radius"
	HoldIrreversible   HoldReason = "irreversible"
	HoldStepUp         HoldReason = "step_up"
	HoldUndoNeededAppr HoldReason = "undo_needed_approval"
	HoldGate           HoldReason = "gate"
	// HoldITSMOrigin holds every ITSM-originated write no gate definition claimed (K8).
	HoldITSMOrigin HoldReason = "itsm_origin"
	// HoldLinkedRequest holds every operation that resubmits a workflow Request, so a new plan no
	// definition matches is never run unapproved. A gate allow does not release it.
	HoldLinkedRequest HoldReason = "linked_request"
)

// HoldReasons lists every recorded hold reason. The operations_hold_reason_check constraint must list
// exactly these (migrations.TestHoldReasonCheckMatchesKernel).
var HoldReasons = []HoldReason{HoldBlastRadius, HoldIrreversible, HoldStepUp, HoldUndoNeededAppr, HoldGate, HoldITSMOrigin, HoldLinkedRequest}

// PermApprove is the permission the kernel's single approval requires over every item (rule 8).
const PermApprove authz.Permission = "operation.approve"

// Origins of an operation (DM-41).
const (
	OriginConsole    = "console"
	OriginAPI        = "api"
	OriginCSV        = "csv"
	OriginWorkflow   = "workflow"
	OriginAutomation = "automation"
	OriginReport     = "report_results"
	OriginUndo       = "undo"
	OriginMigration  = "migration"
	OriginITSM       = "itsm"
)

var validOrigins = map[string]bool{OriginConsole: true, OriginAPI: true, OriginCSV: true, OriginWorkflow: true,
	OriginAutomation: true, OriginReport: true, OriginUndo: true, OriginMigration: true,
	OriginITSM: true}

// Settings are the tenant settings the kernel's hold rules read.
type Settings interface {
	// ApprovalForIrreversible reports the tenant setting "approval for irreversible changes".
	ApprovalForIrreversible(ctx context.Context) (bool, error)
}

// Holder decides the kernel holds of a plan. It returns HoldNone to let the gate decide alone, and
// ErrNoApprovalPath when a hold is needed and nothing could ever approve it.
type holdInput struct {
	d            Descriptor
	input        Input // the persisted validated Input; nil for a SecretInput Action
	req          Request
	items        int
	worst        Reversibility
	irrevSetting bool
}

// ErrNoApprovalPath is returned when an operation must be held but no approval path exists.
var ErrNoApprovalPath = errors.New("operation: held, and no approval path exists")

// kernelHold applies rule 8's kernel hold rules in order. The first that matches names the hold.
func kernelHold(in holdInput) HoldReason {
	chain := in.req.Actor
	switch {
	case in.req.Origin == OriginUndo && in.req.UndoNeededApproval:
		return HoldUndoNeededAppr
	case !in.req.FreshStepUp && !canStepUp(chain) && in.d.NeedsStepUp(in.input):
		return HoldStepUp
	case in.req.MaxObjects > 0 && in.items > in.req.MaxObjects && (in.req.Origin == OriginAutomation || in.req.Origin == OriginITSM):
		return HoldBlastRadius
	case in.worst == Irreversible && in.irrevSetting:
		return HoldIrreversible
	case in.req.Origin == OriginITSM: // last: any other kernel reason keeps its own rules
		return HoldITSMOrigin
	case in.req.LinkRef != "": // last: any other kernel reason keeps its own rules
		return HoldLinkedRequest
	}
	return HoldNone
}

// canStepUp reports whether the initiator chain can complete a fresh MFA: an interactive human
// session can; an API token or an automation policy cannot.
func canStepUp(c authority.Chain) bool {
	if c.Requester.Kind != authority.Human {
		return false
	}
	for _, p := range c.Via {
		if p.Kind == authority.APIToken || p.Kind == authority.Automation {
			return false
		}
	}
	return true
}

// Approval is an approver's identity and session facts, supplied by the console's session layer and
// never by the request body.
type Approval struct {
	Principal authority.Principal
	// Interactive is true for an interactive human session. An API token or an automation policy
	// never approves, whatever its permissions.
	Interactive bool
	// FreshStepUp: the approver completed a fresh MFA (TM-D16).
	FreshStepUp bool
}

// Provenance answers the sock-puppet question of rule 8 (a) to (e): did a asked-about principal create
// the other's account, grant it operation.approve, bind its directory_ref, add it to its granting
// group, or set its password or sign-in binding, since the given time? The rule runs both ways; the
// kernel asks in both directions.
type Provenance interface {
	// Tied reports whether `actor` did any of (a) to (e) to `subject` since `since`, through activeDIQ.
	// The kinds matter: only an API token or an automation policy may have no account; for any other
	// principal a missing account is an error, never "not tied".
	Tied(ctx context.Context, t tenant.ID, actor, subject authority.Principal, since time.Time) (bool, error)
	// Unexplained reports whether the approver joined a group through which it holds operation.approve
	// since `since`, by inventory history, with no add made through activeDIQ. That approval is allowed
	// but alerts the tenant-owners.
	Unexplained(ctx context.Context, t tenant.ID, approver authority.Principal, since time.Time) (bool, error)
}

// Alerter records a security alert for the tenant-owner accounts, in the transaction that decides what
// the alert is about. It only inserts: delivery is somebody else's job, and no owner is looked up here.
// An alert whose Key is already recorded is not an error.
type Alerter interface {
	Alert(ctx context.Context, tx store.Tx, t tenant.ID, a Alert) error
}

// Alert is one security alert. It carries identifiers and reason codes, never values.
type Alert struct {
	Key       string // dedupe key: one row per key
	Severity  string // SeverityHigh, SeverityCritical
	Reason    string
	Operation string
	Principal authority.PrincipalID // the refused approver, or who ran the operation
	// The fields below are set by the tier0_after_write alert (ADR-0005 rule 7): the objects with
	// their bases (empty = unclassified), which source found them, the DC the finding was read on,
	// the step and its attempt, and the initiator chain behind the write.
	Objects   []step.Tier0Finding
	Source    string // Tier0SourceConnector, Tier0SourceServer or Tier0SourceAction
	DC        string
	Step      step.Key
	Attempt   int
	Initiator authority.Chain
}

// Errors of the approval path. None names a person's attributes.
var (
	ErrSelfApproval   = errors.New("operation: the approver is in the initiator chain")
	ErrNotHuman       = errors.New("operation: only an interactive human session approves")
	ErrStepUpRequired = errors.New("operation: approval needs a fresh step-up")
	ErrSockPuppet     = errors.New("operation: the approver is tied to the initiator")
	ErrStalePlanHash  = errors.New("operation: approval is for a different plan hash")
	ErrNotAwaiting    = errors.New("operation: operation is not awaiting approval")
	ErrNotApprover    = errors.New("operation: approver does not hold operation.approve over every item")
)

// sockPuppetWindow is how far back rule 8 (a) to (e) look.
const sockPuppetWindow = 30 * 24 * time.Hour
