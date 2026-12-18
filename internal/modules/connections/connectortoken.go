package connections

// The enrolment token of a connection's connector (M2a-F3 S3). Issuing it creates a pending component,
// its token and the connection's binding to it in one transaction. The plaintext exists only in the
// handler's memory and in its one response: the Action carries the SHA-256.

import (
	"context"
	"encoding/hex"
	jsonv2 "encoding/json/v2"
	"errors"
	"strings"
	"time"
	"unicode"

	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/modules/connections/api"
	"github.com/skenzeriq/activediq/internal/platform/apihost/apitypes"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/fleet/fleetsql"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
)

const (
	// ConnectorTokenActionID is the Store Action behind issueConnectorToken.
	ConnectorTokenActionID operation.ActionID = "connections.connector_token.issue"
	// AuditEnrollmentIssued is the event the runner writes, for refusals as well. Its changes name the
	// connection, the component bound to it and the token id, never the token or its hash.
	AuditEnrollmentIssued = "fleet.enrollment.issued"
)

// ConnectorTokenInput is the Action's input. TokenSHA256 is the hex SHA-256 of the token.
type ConnectorTokenInput struct {
	ConnectionID string `json:"connection_id"`
	ComponentID  string `json:"component_id"`
	// EnrollmentRef is the id of the enrolment token row.
	EnrollmentRef string `json:"enrollment_ref"`
	TokenSHA256   string `json:"token_sha256"`
}

type connectorTokenOutcome struct {
	ComponentID string    `json:"component_id"`
	ExpiresAt   time.Time `json:"expires_at"`
}

// componentName is the connection's name as the fleet accepts it.
func componentName(displayName string) string {
	name := []rune(strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, displayName)))
	if len(name) == 0 {
		return "connector"
	}
	return string(name[:min(len(name), 200)])
}

// ConnectorTokenAction builds the Action. The runner checks fleet.enrollment.issue and the step-up at
// Plan and again at Apply.
func ConnectorTokenAction() (operation.Action, error) {
	return operation.Define(operation.Typed[ConnectorTokenInput, ConnectorTokenInput, connectorTokenOutcome]{
		Descriptor: operation.Descriptor{
			ID: ConnectorTokenActionID, Version: 1, Permission: fleetsql.PermissionIssue, ScopeClass: authz.ScopeTenant,
			Input: "#/components/schemas/ConnectorToken", Target: operation.TargetStore, TargetClass: rbac.TargetClassTenant,
			Reversibility: operation.Irreversible, AuditKind: AuditEnrollmentIssued, StepUp: true, ControlPlane: true,
		},
		Plan: func(ctx context.Context, pc operation.PlanContext, in ConnectorTokenInput) ([]operation.TypedStep[ConnectorTokenInput], error) {
			var tid string
			if err := pc.Tx.QueryRow(ctx, `SELECT coalesce(current_setting('app.tenant_id', true), '')`).Scan(&tid); err != nil || tid == "" {
				return nil, errors.New("connections: no tenant context")
			}
			bs, err := connection.Store{}.Bindings(ctx, pc.Tx, connection.ID(in.ConnectionID))
			if err != nil {
				return nil, err
			}
			var bound []string
			for _, b := range bs {
				if b.Target == connection.TargetComponent {
					bound = append(bound, b.ComponentID)
				}
			}
			unused, err := fleetsql.PendingAmong(ctx, pc.Tx, bound)
			if err != nil {
				return nil, err
			}
			return []operation.TypedStep[ConnectorTokenInput]{{
				Plan: operation.StepPlan{
					Target: authority.TargetRef{GUID: tid, Class: rbac.TargetClassTenant},
					Kind:   string(ConnectorTokenActionID),
					Diff: []operation.Change{
						{Attribute: "connection_id", After: []string{in.ConnectionID}},
						{Attribute: "component_id", After: []string{in.ComponentID}},
						{Attribute: "enrollment_ref", After: []string{in.EnrollmentRef}},
						{Attribute: "retired_component_id", Before: unused},
					},
					Reversibility:       operation.Irreversible,
					ReversibilityReason: "an issued token cannot be taken back; issuing again retires an unused one",
				},
				Payload: in,
			}}, nil
		},
		Apply: func(ctx context.Context, s step.Step, p operation.TypedStep[ConnectorTokenInput]) (connectorTokenOutcome, error) {
			var none connectorTokenOutcome
			if err := requireHuman(s.Actor()); err != nil {
				return none, err
			}
			in := p.Payload
			var h [32]byte
			if n, err := hex.Decode(h[:], []byte(in.TokenSHA256)); err != nil || n != len(h) {
				return none, operation.ErrInvalid
			}
			c, err := connection.Store{}.Get(ctx, s.Tx(), connection.ID(in.ConnectionID))
			if err != nil {
				return none, err
			}
			issued, err := fleetsql.IssueStep(ctx, s, fleetsql.NewComponent{Kind: fleetsql.KindConnector, Name: componentName(c.DisplayName)},
				fleetsql.IssueIDs{ComponentID: in.ComponentID, TokenID: in.EnrollmentRef}, h)
			if err != nil {
				return none, err
			}
			err = connection.Store{}.AddComponentBinding(ctx, s, c.ID, issued.ComponentID, fleetsql.RetirePending)
			if err != nil {
				return none, err
			}
			return connectorTokenOutcome{ComponentID: issued.ComponentID, ExpiresAt: issued.ExpiresAt}, nil
		},
		Verify: func(ctx context.Context, s step.Step, p operation.TypedStep[ConnectorTokenInput], o connectorTokenOutcome) (operation.Verdict, error) {
			bs, err := connection.Store{}.Bindings(ctx, s.Tx(), connection.ID(p.Payload.ConnectionID))
			if err != nil {
				return operation.Verdict{}, err
			}
			for _, b := range bs {
				if b.ComponentID == o.ComponentID {
					return operation.Verdict{OK: true}, nil
				}
			}
			return operation.Verdict{Reason: "not_bound"}, nil
		},
		Inverse: func(operation.TypedStep[ConnectorTokenInput], connectorTokenOutcome) (ConnectorTokenInput, error) {
			return ConnectorTokenInput{}, operation.ErrIrreversible
		},
	})
}

// reasonTokenIssued is the code of a replayed issue.
const reasonTokenIssued = "token_already_issued"

// IssueConnectorToken implements api.Handlers. The ids come from the Idempotency-Key, so a replay can
// never mint a second token; it cannot show the first again either, and answers 409.
func (h *AttestHandlers) IssueConnectorToken(ctx context.Context, in api.IssueConnectorTokenInput) (api.IssueConnectorTokenOutput, error) {
	tid, chain, sid, err := sessionRequest(ctx)
	if err != nil {
		return nil, err
	}
	if h.Runner == nil || h.StepUp == nil {
		return nil, h.fail("issue token", errors.New("runner or step-up not wired"))
	}
	fresh, err := h.StepUp.Fresh(ctx, tid, sid)
	if err != nil {
		return nil, h.fail("step-up check", err)
	}
	if !fresh {
		return nil, apitypes.StepUpRequired("")
	}
	c, err := h.connectionOf(ctx, tid, in.ConnectionID)
	if err != nil {
		return nil, err
	}
	tok, hash, err := fleetsql.PrepareToken(tid)
	if err != nil {
		return nil, h.fail("issue token", err)
	}
	derive := func(op string) string { return deriveID(op, tid, chain.Requester.ID, string(c.ID), in.IdempotencyKey) }
	ti := ConnectorTokenInput{ConnectionID: string(c.ID), ComponentID: derive("connector-component"),
		EnrollmentRef: derive("connector-token"), TokenSHA256: hex.EncodeToString(hash[:])}
	raw, err := jsonv2.Marshal(ti)
	if err != nil {
		return nil, h.fail("issue token", err)
	}
	res, err := h.Runner.RunStore(ctx, operation.Request{Tenant: tid, Actor: chain, Action: ConnectorTokenActionID, Input: raw,
		Operation: step.OperationID(ti.ComponentID), FreshStepUp: true})
	switch {
	case errors.Is(err, fleetsql.ErrAlreadyIssued):
		p := apitypes.Conflict("the token for this request was shown once and cannot be shown again; use a new Idempotency-Key to issue another")
		code := reasonTokenIssued
		p.Code = &code
		return nil, p
	case errors.Is(err, operation.ErrDenied):
		return nil, apitypes.Forbidden("")
	case errors.Is(err, connection.ErrNotFound):
		return nil, apitypes.NotFound("")
	case err != nil:
		return nil, h.fail("issue token", err)
	}
	if len(res.Steps) != 1 {
		return nil, h.fail("issue token", errors.New("the run answered no step"))
	}
	var out connectorTokenOutcome
	if err := jsonv2.Unmarshal(res.Steps[0].Outcome.Payload, &out); err != nil {
		return nil, h.fail("issue token", err)
	}
	componentID, cerr := apitypes.ParseUUID(ti.ComponentID)
	tokenID, terr := apitypes.ParseUUID(ti.EnrollmentRef)
	if err := errors.Join(cerr, terr); err != nil {
		return nil, h.fail("issue token", err)
	}
	return api.IssueConnectorToken201{Body: api.ConnectorToken{Token: tok.String(), ComponentID: componentID, TokenID: tokenID,
		ExpiresAt: apitypes.NewTimestamp(out.ExpiresAt)}}, nil
}
