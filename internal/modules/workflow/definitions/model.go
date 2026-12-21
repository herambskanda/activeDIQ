// Package definitions is the WorkflowDefinition model (DM-64; M2d-F1 S2): its typed body, the publish
// checks of FR-07, the choice of one definition for a planned operation (FR-06) and the "Manager
// approves" preset. It has no I/O of its own: what publishing must look up comes through Env.
package definitions

import (
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/operation"
)

// AssigneeKind says how a stage names who decides.
type AssigneeKind string

// Assignee kinds. The two manager kinds are dynamic: they are resolved per Request (FR-09).
const (
	AssigneeAccount            AssigneeKind = "account"
	AssigneeRole               AssigneeKind = "role"
	AssigneeGroup              AssigneeKind = "group"
	AssigneeManagerOfTarget    AssigneeKind = "manager_of_target"
	AssigneeManagerOfRequester AssigneeKind = "manager_of_requester"
)

// Assignee is one entry of a stage. ID is the account id, the role id (the built-in owner role's is
// rbac.TenantOwnerRole) or the group's objectGUID; Connection is set for a group only.
type Assignee struct {
	Kind       AssigneeKind `json:"kind"`
	ID         string       `json:"id,omitempty"`
	Connection string       `json:"connection,omitempty"`
}

// Dynamic reports whether the assignee is resolved per Request.
func (a Assignee) Dynamic() bool {
	return a.Kind == AssigneeManagerOfTarget || a.Kind == AssigneeManagerOfRequester
}

// StageKind is review, approval or execute.
type StageKind string

// Stage kinds, in the order stages must come (FR-08).
const (
	StageReview   StageKind = "review"
	StageApproval StageKind = "approval"
	StageExecute  StageKind = "execute"
)

// Quorum is how many assignees of a stage must decide.
type Quorum string

// Quorums.
const (
	QuorumAny Quorum = "any"
	QuorumAll Quorum = "all"
)

// Stage is one level of a definition. Fallback is static and takes over when the assignees cannot.
type Stage struct {
	Kind      StageKind  `json:"kind"`
	Assignees []Assignee `json:"assignees"`
	Fallback  []Assignee `json:"fallback,omitempty"`
	Quorum    Quorum     `json:"quorum"`
}

// ScopeKind is ou, group or connection.
type ScopeKind string

// Scope kinds.
const (
	ScopeOU         ScopeKind = "ou"
	ScopeGroup      ScopeKind = "group"
	ScopeConnection ScopeKind = "connection"
)

// Scope names a target scope by connection and objectGUID, never by DN. Object is empty for a
// connection scope.
type Scope struct {
	Kind       ScopeKind `json:"kind"`
	Connection string    `json:"connection"`
	Object     string    `json:"object,omitempty"`
}

// AppliesTo selects the operations a definition governs. An empty list means "any". An operation the
// kernel holds is matched only by a version whose final stage can release the hold. HoldReasons, when
// set, names every kernel hold and narrows the definition to held operations: the kernel records only
// the first reason of an operation, so one reason cannot be selected.
type AppliesTo struct {
	Actions         []string               `json:"actions,omitempty"`
	Scopes          []Scope                `json:"scopes,omitempty"`
	RequesterRoles  []string               `json:"requesterRoles,omitempty"`
	RequesterGroups []string               `json:"requesterGroups,omitempty"`
	Origins         []string               `json:"origins,omitempty"`
	HoldReasons     []operation.HoldReason `json:"holdReasons,omitempty"`
	MinItems        int                    `json:"minItems,omitzero"`
}

// Definition is the body of one version. The lower Order wins when several match.
type Definition struct {
	Name               string    `json:"name"`
	Order              int       `json:"order"`
	AppliesTo          AppliesTo `json:"appliesTo"`
	Stages             []Stage   `json:"stages"`
	ExpireAfterSeconds int64     `json:"expireAfterSeconds"`
}

// Published is one published or archived version, the thing a Request pins (DM-64.I3).
type Published struct {
	ID      string
	Version int
	// ReleasesHolds records that the publish review found every account of the final stage holding
	// operation.approve over the scope.
	ReleasesHolds bool
	Definition
}

// Expiry bounds and default (FR-13).
const (
	MinExpiry     = time.Hour
	MaxExpiry     = 90 * 24 * time.Hour
	DefaultExpiry = 14 * 24 * time.Hour
)

// ErrBadBody is returned for a stored or submitted body that is not exactly a Definition.
var ErrBadBody = errors.New("workflow definition: bad body")

// Decode reads a body strictly. An unknown member is an error: a misspelt criterion that was dropped
// would widen or empty what the definition governs.
func Decode(raw []byte) (Definition, error) {
	var d Definition
	// v2 refuses trailing data, duplicate names and invalid UTF-8 itself.
	if err := json.Unmarshal(raw, &d, json.RejectUnknownMembers(true)); err != nil {
		return Definition{}, fmt.Errorf("%w: %w", ErrBadBody, err)
	}
	return d, nil
}

// Encode marshals v the way v1 did, so stored bodies and hashes keep their bytes: a nil slice is
// null, map keys are sorted, and <, > and & are escaped.
func Encode(v any) ([]byte, error) {
	return json.Marshal(v, json.FormatNilSliceAsNull(true), json.Deterministic(true), jsontext.EscapeForHTML(true))
}

// ManagerApproves is the preset: one approval stage held by the manager of each target, with the
// given static fallback.
func ManagerApproves(order int, actions []string, fallback []Assignee) Definition {
	return Definition{
		Name:      "Manager approves",
		Order:     order,
		AppliesTo: AppliesTo{Actions: actions},
		Stages: []Stage{{
			Kind:      StageApproval,
			Assignees: []Assignee{{Kind: AssigneeManagerOfTarget}},
			Fallback:  fallback,
			Quorum:    QuorumAll,
		}},
		ExpireAfterSeconds: int64(DefaultExpiry / time.Second),
	}
}
