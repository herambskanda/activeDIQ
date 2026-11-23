package connections

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/skenzeriq/activediq/internal/directory/connection"
	dirinv "github.com/skenzeriq/activediq/internal/directory/inventory"
	dirsync "github.com/skenzeriq/activediq/internal/directory/sync"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
)

// The operator acknowledgement of a reconcile mass-delete refusal (T-1298). T-1196's reconcile refuses to
// delete more than a fifth of a connection's live objects; this Action is how an operator says a real mass
// deletion happened. It lifts the refusal once: the next reconcile may delete up to the acknowledged share,
// and a second refusal needs a new note. The runner enforces the permission and the fresh step-up and
// writes the audit event; the note and the human behind the request are in it.
const (
	MassDeleteAckActionID operation.ActionID = "connections.mass_delete.acknowledge"
	// MassDeleteAckPermission is asked of the authorizer at the tenant store root.
	MassDeleteAckPermission authz.Permission = "connections.mass_delete.acknowledge"
	// AuditMassDeleteAcknowledged is the event the runner writes, for refusals as well.
	AuditMassDeleteAcknowledged = "connections.mass_delete.acknowledged"
)

// MassDeleteAckInput names the connection and carries the operator's note.
type MassDeleteAckInput struct {
	ConnectionID string `json:"connection_id"`
	Note         string `json:"note"`
}

type massDeletePayload struct {
	ConnectionID string `json:"connection_id"`
	Note         string `json:"note"`
	RefusalID    string `json:"refusal_id"`
	Gone         int    `json:"gone"`
	Considered   int    `json:"considered"`
	NC           string `json:"nc"`
}

// MassDeleteAckOutcome is what Apply did.
type MassDeleteAckOutcome struct {
	RefusalID  string  `json:"refusal_id"`
	AllowShare float64 `json:"allow_share"`
}

// MassDeleteAcknowledge builds the Action.
func MassDeleteAcknowledge() (operation.Action, error) {
	var st dirsync.MassDeleteStore
	return operation.Define(operation.Typed[MassDeleteAckInput, massDeletePayload, MassDeleteAckOutcome]{
		Descriptor: operation.Descriptor{
			ID: MassDeleteAckActionID, Version: 1, Permission: MassDeleteAckPermission, ScopeClass: authz.ScopeTenant,
			Input: "#/components/schemas/MassDeleteAcknowledge", Target: operation.TargetStore,
			Reversibility: operation.Irreversible, // an acknowledgement is evidence: no undo; it is spent by the next reconcile
			AuditKind:     AuditMassDeleteAcknowledged, StepUp: true, ControlPlane: true,
		},
		Plan: func(ctx context.Context, pc operation.PlanContext, in MassDeleteAckInput) ([]operation.TypedStep[massDeletePayload], error) {
			cid, err := connection.ParseID(in.ConnectionID)
			if err != nil {
				return nil, err
			}
			note := strings.TrimSpace(in.Note)
			if n := utf8.RuneCountInString(note); n == 0 || n > dirsync.MaxNoteRunes {
				return nil, fmt.Errorf("%w: the note must be 1 to %d characters", operation.ErrInvalid, dirsync.MaxNoteRunes)
			}
			var tid string
			if err := pc.Tx.QueryRow(ctx, `SELECT coalesce(current_setting('app.tenant_id', true), '')`).Scan(&tid); err != nil || tid == "" {
				return nil, errors.New("connections: no tenant context")
			}
			r, err := st.Open(ctx, pc.Tx, dirinv.ConnectionID(cid))
			if errors.Is(err, dirsync.ErrNoRefusal) {
				return nil, fmt.Errorf("%w: the connection has no open mass-delete refusal", operation.ErrInvalid)
			}
			if err != nil {
				return nil, err
			}
			if r.State != "open" {
				return nil, fmt.Errorf("%w: the refusal is already acknowledged", operation.ErrInvalid)
			}
			return []operation.TypedStep[massDeletePayload]{{
				Plan: operation.StepPlan{
					Target: authority.TargetRef{GUID: tid, Class: rbac.TargetClassTenant},
					Kind:   "connections.mass_delete.acknowledge",
					Diff: []operation.Change{{Attribute: "connection_id", After: []string{string(cid)}},
						{Attribute: "refused_objects", After: []string{strconv.Itoa(r.Gone) + " of " + strconv.Itoa(r.Considered)}},
						{Attribute: "note", After: []string{note}}},
					Reversibility:       operation.Irreversible,
					ReversibilityReason: "an acknowledgement is evidence; the next reconcile spends it",
				},
				Payload: massDeletePayload{ConnectionID: string(cid), Note: note, RefusalID: r.ID, Gone: r.Gone, Considered: r.Considered, NC: string(r.NC)},
			}}, nil
		},
		Apply: func(ctx context.Context, s step.Step, p operation.TypedStep[massDeletePayload]) (MassDeleteAckOutcome, error) {
			if err := requireHuman(s.Actor()); err != nil {
				return MassDeleteAckOutcome{}, err
			}
			tx := s.Tx()
			if tx == nil {
				return MassDeleteAckOutcome{}, errors.New("connections: acknowledgement needs the runner's transaction")
			}
			// The human behind the request, never the token or automation that carried it.
			r, err := st.Acknowledge(ctx, tx, dirinv.ConnectionID(p.Payload.ConnectionID),
				dirsync.MassDeleteRefusal{ID: p.Payload.RefusalID, Gone: p.Payload.Gone, Considered: p.Payload.Considered, NC: dirinv.GUID(p.Payload.NC)}, p.Payload.Note, string(s.Actor().Requester.ID), time.Now().UTC())
			if errors.Is(err, dirsync.ErrNoRefusal) {
				return MassDeleteAckOutcome{}, fmt.Errorf("%w: the refusal is gone or already acknowledged", operation.ErrInvalid)
			}
			if errors.Is(err, dirsync.ErrRefusalChanged) {
				return MassDeleteAckOutcome{}, fmt.Errorf("%w: %v", operation.ErrInvalid, err)
			}
			if err != nil {
				return MassDeleteAckOutcome{}, err
			}
			return MassDeleteAckOutcome{RefusalID: r.ID, AllowShare: r.AllowShare}, nil
		},
		Verify: func(ctx context.Context, s step.Step, p operation.TypedStep[massDeletePayload], o MassDeleteAckOutcome) (operation.Verdict, error) {
			sh, id, ok, err := st.Allowance(ctx, s.Tx(), dirinv.ConnectionID(p.Payload.ConnectionID), time.Now().UTC())
			if err != nil {
				return operation.Verdict{}, err
			}
			if !ok || id != o.RefusalID || sh != o.AllowShare {
				return operation.Verdict{Reason: "acknowledgement_not_in_force"}, nil
			}
			return operation.Verdict{OK: true}, nil
		},
		Inverse: func(operation.TypedStep[massDeletePayload], MassDeleteAckOutcome) (MassDeleteAckInput, error) {
			return MassDeleteAckInput{}, operation.ErrIrreversible
		},
	})
}
