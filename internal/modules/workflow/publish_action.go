package workflow

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	"github.com/skenzeriq/activediq/internal/modules/workflow/definitions"
	"github.com/skenzeriq/activediq/internal/modules/workflow/defstore"
	"github.com/skenzeriq/activediq/internal/modules/workflow/store"
	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
	dbstore "github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// PublishActionID publishes a definition draft; AuditPublished is its audit kind.
const (
	PublishActionID operation.ActionID = "workflow.definition.publish"
	AuditPublished  audit.Kind         = "workflow.definition.published"

	targetClassDefinition = "workflow_definition"
)

type publishInput struct {
	DefinitionID string `json:"definitionId"`
	Revision     int    `json:"revision"`
}

type publishPayload struct {
	DefinitionID string `json:"definitionId"`
	Revision     int    `json:"revision"`
	Tenant       string `json:"tenant"`
}

type publishOutcome struct {
	Version int `json:"version"`
}

// switchRead is store.Enabled or store.ShareEnabled.
type switchRead func(context.Context, dbstore.Tx, string) (bool, error)

// publishRefused carries the review's findings out of the Action.
type publishRefused struct{ findings []definitions.Finding }

func (*publishRefused) Error() string   { return definitions.ErrRefused.Error() }
func (*publishRefused) Unwrap() []error { return []error{definitions.ErrRefused, operation.ErrInvalid} }

// review reads the draft at the revision and runs the publish checks in tx. Besides FR-07 it refuses
// every definition whose final stage cannot hold operation.approve. enabled reads the switch:
// store.Enabled in Plan, whose transaction is READ ONLY and takes no row lock, and store.ShareEnabled
// in the writing transaction, so that a switch-off waits for the write.
func review(ctx context.Context, tx dbstore.Tx, tid tenant.ID, status rbac.OwnerStatus, enabled switchRead, id string, revision int) (definitions.Validated, []definitions.Published, error) {
	var none definitions.Validated
	on, err := enabled(ctx, tx, tid.String())
	if err != nil {
		return none, nil, err
	}
	if !on {
		return none, nil, store.ErrDisabled
	}
	draft, err := defstore.GetDraft(ctx, tx, tid.String(), id)
	if err != nil {
		return none, nil, err
	}
	if draft.Revision != revision {
		return none, nil, defstore.ErrStale
	}
	published, err := defstore.ListPublished(ctx, tx, tid.String())
	if err != nil {
		return none, nil, err
	}
	env, err := newPublishEnv(ctx, tx, tid, status)
	if err != nil {
		return none, nil, err
	}
	v, findings, err := definitions.Validate(ctx, draft, published, env)
	if errors.Is(err, definitions.ErrRefused) {
		return none, nil, &publishRefused{findings: findings}
	}
	if err != nil {
		return none, nil, err
	}
	if !v.ReleasesHolds() {
		return none, nil, &publishRefused{findings: []definitions.Finding{
			{Code: definitions.FindingKernelHold, Stage: len(v.Definition().Stages), Refusal: true}}}
	}
	return v, published, nil
}

// publishAction is the Action behind publishWorkflowDefinition. A publish is not undone: publishing
// again makes the next version.
func publishAction(status rbac.OwnerStatus) (operation.Action, error) {
	tenantOf := func(text string) (tenant.ID, error) {
		t, err := parseTenant(text)
		if err != nil {
			return t, fmt.Errorf("%w: tenant", operation.ErrInvalid)
		}
		return t, nil
	}
	return operation.Define(operation.Typed[publishInput, publishPayload, publishOutcome]{
		Descriptor: operation.Descriptor{
			ID: PublishActionID, Version: 1, Permission: rbac.WorkflowDefine, ScopeClass: authz.ScopeTenant,
			Input:  "#/components/schemas/WorkflowDefinitionPublishInput",
			Target: operation.TargetStore, TargetClass: targetClassDefinition, Reversibility: operation.Lossy, AuditKind: AuditPublished,
			StepUp: true, ControlPlane: true,
		},
		Plan: func(ctx context.Context, pc operation.PlanContext, in publishInput) ([]operation.TypedStep[publishPayload], error) {
			var text string
			if err := pc.Tx.QueryRow(ctx, `SELECT coalesce(current_setting('app.tenant_id', true), '')`).Scan(&text); err != nil {
				return nil, err
			}
			tid, err := tenantOf(text)
			if err != nil {
				return nil, err
			}
			v, published, err := review(ctx, pc.Tx, tid, status, store.Enabled, in.DefinitionID, in.Revision)
			if err != nil {
				return nil, err
			}
			before, version := []string(nil), 0
			for _, p := range published {
				if p.ID != in.DefinitionID {
					continue
				}
				body, err := encodeDefinition(p.Definition)
				if err != nil {
					return nil, err
				}
				before, version = []string{body}, p.Version
			}
			changes := []operation.Change{{Attribute: "definition", Before: before, After: []string{string(v.Body())}}}
			if version > 0 {
				changes = append(changes, operation.Change{Attribute: "superseded_version", After: []string{strconv.Itoa(version)}})
			}
			return []operation.TypedStep[publishPayload]{{
				Plan: operation.StepPlan{
					Target: authority.TargetRef{GUID: text, Class: targetClassDefinition},
					Kind:   string(PublishActionID), Diff: changes, Reversibility: operation.Lossy,
					ReversibilityReason: "a published version is immutable; publishing again makes the next one",
				},
				Payload: publishPayload{DefinitionID: in.DefinitionID, Revision: in.Revision, Tenant: text},
			}}, nil
		},
		Apply: func(ctx context.Context, s step.Step, p operation.TypedStep[publishPayload]) (publishOutcome, error) {
			// Who may approve is a person's decision: the audit event must name the human who made it.
			if s.Actor().Requester.Kind != authority.Human {
				return publishOutcome{}, fmt.Errorf("%w: human_required", operation.ErrDenied)
			}
			tid, err := tenantOf(p.Payload.Tenant)
			if err != nil {
				return publishOutcome{}, err
			}
			// Reviewed again in the writing transaction: only a Validated of this moment is stored.
			v, _, err := review(ctx, s.Tx(), tid, status, store.ShareEnabled, p.Payload.DefinitionID, p.Payload.Revision)
			if err != nil {
				return publishOutcome{}, err
			}
			version, err := defstore.Publish(ctx, s, p.Payload.Tenant, v, string(s.Actor().Requester.ID))
			return publishOutcome{Version: version}, err
		},
		Verify: func(ctx context.Context, s step.Step, p operation.TypedStep[publishPayload], out publishOutcome) (operation.Verdict, error) {
			// Pinned finds a published or since archived version, never a draft.
			if _, err := defstore.Pinned(ctx, s.Tx(), p.Payload.Tenant, p.Payload.DefinitionID, out.Version); err != nil {
				return operation.Verdict{}, err
			}
			return operation.Verdict{OK: true}, nil
		},
		Inverse: func(operation.TypedStep[publishPayload], publishOutcome) (publishInput, error) {
			return publishInput{}, operation.ErrIrreversible
		},
	})
}
