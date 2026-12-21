package connections

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// Managed roots (M2b-F11 S2b): changing them widens what the product may write, so it is a Store Action
// (ADR-0005 rule 10).
const (
	UpdateManagedRootsActionID operation.ActionID = "connections.managedroots.update"
	// RestoreManagedRootsActionID exists only so the family's undo routes can answer "irreversible": the
	// kernel looks the restore Action up before it looks at reversibility. It plans nothing.
	RestoreManagedRootsActionID operation.ActionID = "connections.managedroots.restore"
)

// Refusals of the Action beside the root reason codes of directory/connection.
const (
	// reasonRootNotChecked: the caller did not probe this root for this connection. The HTTP handlers
	// always do; a workflow or an approval replan cannot, and is refused.
	reasonRootNotChecked = "root_not_checked"
	reasonNoRestore      = "restore_unsupported"
)

// ErrRootProbeFailed: a root could not be read from the directory, so it is not accepted.
var ErrRootProbeFailed = errors.New("connections: a managed root could not be checked in the directory")

// ManagedRootsInput is the Action's input. An empty list clears the roots.
type ManagedRootsInput struct {
	ConnectionID string   `json:"connection_id"`
	Roots        []string `json:"roots"`
}

type managedRootsStep struct {
	ConnectionID string   `json:"connection_id"`
	Roots        []string `json:"roots"`
	Before       []string `json:"before"`
}

type managedRootsOutcome struct {
	ConnectionID string `json:"connection_id"`
}

type rootResult struct {
	state connection.RootState
	err   error
}

// rootProbesKey carries the live reads of one request on the context, never in the Action's input, so no
// client can supply them. The tenant and connection are part of the key: a lookup for any other pair
// finds nothing, and no tenant ID is ever read back out of the context (ADR-0002 rule 5).
type rootProbesKey struct {
	tid  tenant.ID
	conn connection.ID
}

// ProbeRoots reads every candidate root from the directory and returns a context that carries what it
// read, for SubmitStore or PreviewStore. Call it outside any transaction: the connector source opens
// its own. A set the Action would refuse anyway is not read. A nil probe, or a connection with no
// verified directory identity, records a failure; the first failure ends the reads.
func ProbeRoots(ctx context.Context, probe connection.RootProbe, tid tenant.ID, conn connection.Connection, roots []string) context.Context {
	set, err := connection.CanonRoots(roots)
	if err != nil || connection.RootsSettable(conn) != nil {
		return ctx
	}
	got := make(map[string]rootResult, len(set))
	for _, g := range set {
		var r rootResult
		switch {
		case probe == nil:
			r.err = errors.New("connections: no root probe wired")
		case conn.DirectoryIdentity == "":
			r.err = errors.New("connections: the connection has no verified directory identity")
		default:
			r.state, r.err = probe.ProbeRoot(ctx, tid, conn, g)
		}
		got[g] = r
		if r.err != nil {
			break
		}
	}
	return context.WithValue(ctx, rootProbesKey{tid, conn.ID}, got)
}

// checkRoots fails closed: every root of set needs a probe result of this tenant and connection.
func checkRoots(ctx context.Context, tid tenant.ID, id connection.ID, set []string) error {
	got, _ := ctx.Value(rootProbesKey{tid, id}).(map[string]rootResult)
	refuse := func(code string) error {
		return &operation.PlanRefusal{Code: code, Target: authority.TargetRef{Connection: string(id), GUID: string(id), Class: "connection"}}
	}
	for _, g := range set {
		r, ok := got[g]
		switch {
		case !ok:
			return refuse(reasonRootNotChecked)
		case r.err != nil:
			return fmt.Errorf("%w: %w", ErrRootProbeFailed, r.err)
		case !r.state.Exists:
			return refuse(connection.ReasonRootNotFound)
		case r.state.Tier0:
			return refuse(connection.ReasonRootTier0)
		case !r.state.Container:
			return refuse(connection.ReasonRootClass)
		}
	}
	return nil
}

func managedRootsDescriptor(id operation.ActionID) operation.Descriptor {
	return operation.Descriptor{
		ID: id, Version: 1, Permission: ManagePermission, ScopeClass: authz.ScopeTenant, TargetClass: rbac.TargetClassTenant,
		Input: "#/components/schemas/ConnectionManagedRootsSet", Target: operation.TargetStore,
		// An undo cannot probe the previous roots; the way back is a new set.
		Reversibility: operation.Irreversible,
		AuditKind:     connection.AuditManagedRootsChanged, ControlPlane: true,
	}
}

// UpdateManagedRootsAction replaces a connection's managed roots. Plan accepts only roots the request
// probed (ProbeRoots).
func UpdateManagedRootsAction() (operation.Action, error) {
	d := managedRootsDescriptor(UpdateManagedRootsActionID)
	d.StepUp = true
	return operation.Define(operation.Typed[ManagedRootsInput, managedRootsStep, managedRootsOutcome]{
		Descriptor: d,
		Plan: func(ctx context.Context, pc operation.PlanContext, in ManagedRootsInput) ([]operation.TypedStep[managedRootsStep], error) {
			set, err := connection.CanonRoots(in.Roots)
			if err != nil {
				return nil, err
			}
			id, err := connection.ParseID(in.ConnectionID)
			if err != nil {
				return nil, err
			}
			c, err := connection.Store{}.Get(ctx, pc.Tx, id)
			if err != nil {
				return nil, err
			}
			if err := connection.RootsSettable(c); err != nil {
				return nil, err
			}
			now, err := connection.Store{}.ManagedRoots(ctx, pc.Tx, id)
			if err != nil {
				return nil, err
			}
			if slices.Equal(now.Roots, set) {
				return nil, nil
			}
			if err := checkRoots(ctx, pc.Tenant, id, set); err != nil {
				return nil, err
			}
			return []operation.TypedStep[managedRootsStep]{{
				Plan: operation.StepPlan{
					Target: authority.TargetRef{GUID: pc.Tenant.String(), Class: rbac.TargetClassTenant},
					Kind:   string(UpdateManagedRootsActionID),
					Diff: []operation.Change{
						{Attribute: "connection_id", After: []string{string(id)}},
						{Attribute: "managed_roots", Before: now.Roots, After: set},
					},
					Reversibility:       operation.Irreversible,
					ReversibilityReason: "the previous roots cannot be checked again by an undo; set them again instead",
				},
				Payload: managedRootsStep{ConnectionID: string(id), Roots: set, Before: now.Roots},
			}}, nil
		},
		Apply: func(ctx context.Context, s step.Step, p operation.TypedStep[managedRootsStep]) (managedRootsOutcome, error) {
			if err := requireHuman(s.Actor()); err != nil {
				return managedRootsOutcome{}, err
			}
			in := p.Payload
			err := connection.Store{}.ReplaceManagedRoots(ctx, s, connection.ID(in.ConnectionID), in.Roots, in.Before,
				time.Now().Truncate(time.Microsecond))
			return managedRootsOutcome{ConnectionID: in.ConnectionID}, err
		},
		Verify: func(ctx context.Context, s step.Step, p operation.TypedStep[managedRootsStep], _ managedRootsOutcome) (operation.Verdict, error) {
			m, err := connection.Store{}.ManagedRoots(ctx, s.Tx(), connection.ID(p.Payload.ConnectionID))
			if err != nil {
				return operation.Verdict{}, err
			}
			if !slices.Equal(m.Roots, p.Payload.Roots) {
				return operation.Verdict{Reason: "roots_mismatch"}, nil
			}
			return operation.Verdict{OK: true}, nil
		},
		Inverse: func(operation.TypedStep[managedRootsStep], managedRootsOutcome) (ManagedRootsInput, error) {
			return ManagedRootsInput{}, operation.ErrIrreversible
		},
	})
}

// RestoreManagedRootsAction refuses every plan; see RestoreManagedRootsActionID.
func RestoreManagedRootsAction() (operation.Action, error) {
	return operation.Define(operation.Typed[ManagedRootsInput, managedRootsStep, managedRootsOutcome]{
		Descriptor: managedRootsDescriptor(RestoreManagedRootsActionID),
		Plan: func(context.Context, operation.PlanContext, ManagedRootsInput) ([]operation.TypedStep[managedRootsStep], error) {
			return nil, &operation.PlanRefusal{Code: reasonNoRestore}
		},
		Apply: func(context.Context, step.Step, operation.TypedStep[managedRootsStep]) (managedRootsOutcome, error) {
			return managedRootsOutcome{}, operation.ErrIrreversible
		},
		Verify: func(context.Context, step.Step, operation.TypedStep[managedRootsStep], managedRootsOutcome) (operation.Verdict, error) {
			return operation.Verdict{}, operation.ErrIrreversible
		},
		Inverse: func(operation.TypedStep[managedRootsStep], managedRootsOutcome) (ManagedRootsInput, error) {
			return ManagedRootsInput{}, operation.ErrIrreversible
		},
	})
}
