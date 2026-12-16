package connections

import (
	"context"
	"errors"
	"strconv"

	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
)

const (
	// CreateActionID is the Store Action behind createConnection.
	CreateActionID operation.ActionID = "connections.connection.create"
	// AuditConnectionCreated is the event the runner writes, for refusals as well.
	AuditConnectionCreated = "connection.created"
)

// CreateInput is the Action's input. The ids are derived from the request key by the handler, which
// makes a retry land on the same rows.
type CreateInput struct {
	ConnectionID string `json:"connection_id"`
	Kind         string `json:"kind"`
	DisplayName  string `json:"display_name"`
	Transport    string `json:"transport"`
	CredentialID string `json:"credential_id"`
	// Generate: no credential was named, so create a connector-local reference under CredentialID.
	Generate bool `json:"generate"`
}

type createOutcome struct {
	ConnectionID string `json:"connection_id"`
}

// CreateConnectionAction creates a draft connection and binds its credential in one transaction.
// A nil refs refuses every Apply.
func CreateConnectionAction(refs connection.CredentialRefs) (operation.Action, error) {
	return operation.Define(operation.Typed[CreateInput, CreateInput, createOutcome]{
		Descriptor: operation.Descriptor{
			ID: CreateActionID, Version: 1, Permission: ManagePermission, ScopeClass: authz.ScopeTenant,
			Input: "#/components/schemas/ConnectionCreate", Target: operation.TargetStore, TargetClass: rbac.TargetClassTenant,
			Reversibility: operation.Irreversible, // there is no discard operation yet
			AuditKind:     AuditConnectionCreated, StepUp: true, ControlPlane: true,
		},
		Plan: func(ctx context.Context, pc operation.PlanContext, in CreateInput) ([]operation.TypedStep[CreateInput], error) {
			var tid string
			if err := pc.Tx.QueryRow(ctx, `SELECT coalesce(current_setting('app.tenant_id', true), '')`).Scan(&tid); err != nil || tid == "" {
				return nil, errors.New("connections: no tenant context")
			}
			return []operation.TypedStep[CreateInput]{{
				Plan: operation.StepPlan{
					Target: authority.TargetRef{GUID: tid, Class: rbac.TargetClassTenant},
					Kind:   string(CreateActionID),
					Diff: []operation.Change{
						{Attribute: "connection_id", After: []string{in.ConnectionID}},
						{Attribute: "kind", After: []string{in.Kind}},
						{Attribute: "display_name", After: []string{in.DisplayName}},
						{Attribute: "transport", After: []string{in.Transport}},
						{Attribute: "credential_id", After: []string{in.CredentialID}},
						{Attribute: "credential_generated", After: []string{strconv.FormatBool(in.Generate)}},
					},
					Reversibility:       operation.Irreversible,
					ReversibilityReason: "a draft connection cannot be discarded yet",
				},
				Payload: in,
			}}, nil
		},
		Apply: func(ctx context.Context, s step.Step, p operation.TypedStep[CreateInput]) (createOutcome, error) {
			if err := requireHuman(s.Actor()); err != nil {
				return createOutcome{}, err
			}
			if refs == nil {
				return createOutcome{}, errors.New("connections: no credential store wired")
			}
			in := p.Payload
			c, err := connection.Store{}.Create(ctx, s.Tx(), connection.New{ID: connection.ID(in.ConnectionID),
				Kind: connection.Kind(in.Kind), DisplayName: in.DisplayName,
				CredentialID: connection.CredentialID(in.CredentialID), Transport: connection.Transport(in.Transport)})
			if err != nil {
				return createOutcome{}, err
			}
			if err := refs.BindCredential(ctx, s, c.ID, c.CredentialID, in.Generate); err != nil {
				return createOutcome{}, err
			}
			return createOutcome{ConnectionID: string(c.ID)}, nil
		},
		Verify: func(ctx context.Context, s step.Step, p operation.TypedStep[CreateInput], o createOutcome) (operation.Verdict, error) {
			c, err := connection.Store{}.Get(ctx, s.Tx(), connection.ID(o.ConnectionID))
			if err != nil {
				return operation.Verdict{}, err
			}
			if c.State != connection.StateDraft {
				return operation.Verdict{Reason: "not_a_draft"}, nil
			}
			return operation.Verdict{OK: true}, nil
		},
		Inverse: func(operation.TypedStep[CreateInput], createOutcome) (CreateInput, error) {
			return CreateInput{}, operation.ErrIrreversible
		},
	})
}
