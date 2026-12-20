package workflow

import (
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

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
)

// The draft Actions and their audit kinds.
const (
	CreateDraftActionID operation.ActionID = "workflow.definition.create"
	UpdateDraftActionID operation.ActionID = "workflow.definition.update"
	DeleteDraftActionID operation.ActionID = "workflow.definition.delete"

	AuditDraftCreated audit.Kind = "workflow.definition.created"
	AuditDraftUpdated audit.Kind = "workflow.definition.updated"
	AuditDraftDeleted audit.Kind = "workflow.definition.deleted"
)

// errBadDraft refuses a draft the store cannot hold. Everything else is left to the publish review.
var errBadDraft = errors.New("workflow: the draft needs a name and an order in range")

type createDraftInput struct {
	DefinitionID string `json:"definitionId"`
	// NextVersion drafts the next version of a definition that has one; otherwise the id must be new.
	NextVersion bool                   `json:"nextVersion"`
	Definition  definitions.Definition `json:"definition"`
}

type updateDraftInput struct {
	DefinitionID string                 `json:"definitionId"`
	Revision     int                    `json:"revision"`
	Definition   definitions.Definition `json:"definition"`
}

type deleteDraftInput struct {
	DefinitionID string `json:"definitionId"`
	Revision     int    `json:"revision"`
}

type draftPayload struct {
	DefinitionID string `json:"definitionId"`
	Revision     int    `json:"revision"`
	NextVersion  bool   `json:"nextVersion"`
	Body         string `json:"body"`
	Tenant       string `json:"tenant"`
}

type draftOutcome struct{}

func draftBody(d definitions.Definition) (string, error) {
	if strings.TrimSpace(d.Name) == "" || utf8.RuneCountInString(d.Name) > 200 || d.Order < 0 || d.Order > 1_000_000 {
		return "", errors.Join(errBadDraft, operation.ErrInvalid)
	}
	// Empty lists are written as [], never null, so a stored body always reads back through the contract.
	raw, err := jsonv2.Marshal(d)
	if err != nil {
		return "", err
	}
	// jsonb holds no NUL.
	if strings.Contains(string(raw), `\u0000`) {
		return "", errors.Join(errBadDraft, operation.ErrInvalid)
	}
	return string(raw), nil
}

// draftStep plans the one step of a draft Action: it checks the switch and builds the before and
// after diff. before is nil when there is no draft yet; after is nil for a delete.
func draftStep(id operation.ActionID, p draftPayload, before *definitions.Draft) ([]operation.TypedStep[draftPayload], error) {
	change := operation.Change{Attribute: "definition"}
	if before != nil {
		body, err := draftBody(before.Definition)
		if err != nil {
			return nil, err
		}
		change.Before = []string{body}
	}
	if p.Body != "" {
		change.After = []string{p.Body}
	}
	return []operation.TypedStep[draftPayload]{{
		Plan: operation.StepPlan{
			Target: authority.TargetRef{GUID: p.Tenant, Class: targetClassDefinition},
			Kind:   string(id), Reversibility: operation.Lossy,
			Diff:                []operation.Change{change, {Attribute: "definition_id", After: []string{p.DefinitionID}}},
			ReversibilityReason: "a draft is changed again, not undone",
		},
		Payload: p,
	}}, nil
}

// planTenant reads the transaction's tenant and refuses while approval workflows are off. Plan is READ
// ONLY, so the switch is read unlocked here; Apply reads it again with the row locked.
func planTenant(ctx context.Context, tx dbstore.Tx) (string, error) {
	var text string
	if err := tx.QueryRow(ctx, `SELECT coalesce(current_setting('app.tenant_id', true), '')`).Scan(&text); err != nil {
		return "", err
	}
	if _, err := parseTenant(text); err != nil {
		return "", fmt.Errorf("%w: tenant", operation.ErrInvalid)
	}
	if err := requireOn(ctx, tx, store.Enabled, text); err != nil {
		return "", err
	}
	return text, nil
}

// requireOn refuses with store.ErrDisabled while the switch is off.
func requireOn(ctx context.Context, tx dbstore.Tx, enabled switchRead, tenant string) error {
	on, err := enabled(ctx, tx, tenant)
	if err != nil {
		return err
	}
	if !on {
		return store.ErrDisabled
	}
	return nil
}

// draftAt reads the draft and refuses one that is not at the revision.
func draftAt(ctx context.Context, tx dbstore.Tx, tenant, id string, revision int) (*definitions.Draft, error) {
	d, err := defstore.GetDraft(ctx, tx, tenant, id)
	if err != nil {
		return nil, err
	}
	if d.Revision != revision {
		return nil, defstore.ErrStale
	}
	return &d, nil
}

// draftDefine builds a draft Action: they differ only in what they plan and write.
func draftDefine[In any](id operation.ActionID, kind audit.Kind, input operation.SchemaRef,
	plan func(context.Context, dbstore.Tx, string, In) (draftPayload, *definitions.Draft, error),
	write func(context.Context, step.Step, draftPayload, string) error,
) (operation.Action, error) {
	return operation.Define(operation.Typed[In, draftPayload, draftOutcome]{
		Descriptor: operation.Descriptor{
			ID: id, Version: 1, Permission: rbac.WorkflowDefine, ScopeClass: authz.ScopeTenant, Input: input,
			Target: operation.TargetStore, TargetClass: targetClassDefinition, Reversibility: operation.Lossy, AuditKind: kind, ControlPlane: true,
		},
		Plan: func(ctx context.Context, pc operation.PlanContext, in In) ([]operation.TypedStep[draftPayload], error) {
			tenant, err := planTenant(ctx, pc.Tx)
			if err != nil {
				return nil, err
			}
			p, before, err := plan(ctx, pc.Tx, tenant, in)
			if err != nil {
				return nil, err
			}
			p.Tenant = tenant
			return draftStep(id, p, before)
		},
		Apply: func(ctx context.Context, s step.Step, p operation.TypedStep[draftPayload]) (draftOutcome, error) {
			if s.Actor().Requester.Kind != authority.Human {
				return draftOutcome{}, fmt.Errorf("%w: human_required", operation.ErrDenied)
			}
			if err := requireOn(ctx, s.Tx(), store.ShareEnabled, p.Payload.Tenant); err != nil {
				return draftOutcome{}, err
			}
			return draftOutcome{}, write(ctx, s, p.Payload, string(s.Actor().Requester.ID))
		},
		// The write is one statement that reports its own failure.
		Verify: func(context.Context, step.Step, operation.TypedStep[draftPayload], draftOutcome) (operation.Verdict, error) {
			return operation.Verdict{OK: true}, nil
		},
		Inverse: func(operation.TypedStep[draftPayload], draftOutcome) (In, error) {
			var none In
			return none, operation.ErrIrreversible
		},
	})
}

// draftActions are the Actions behind the draft writes.
func draftActions() ([]operation.Action, error) {
	create, err := draftDefine(CreateDraftActionID, AuditDraftCreated, "#/components/schemas/WorkflowDefinitionCreateInput",
		func(ctx context.Context, tx dbstore.Tx, tenant string, in createDraftInput) (draftPayload, *definitions.Draft, error) {
			// A next version needs a definition that exists. A new id is the handler's, from the key.
			if in.NextVersion {
				d, err := defstore.Get(ctx, tx, tenant, in.DefinitionID)
				if err != nil {
					return draftPayload{}, nil, err
				}
				if d.Draft != nil {
					return draftPayload{}, nil, defstore.ErrDraftExists
				}
			}
			body, err := draftBody(in.Definition)
			return draftPayload{DefinitionID: in.DefinitionID, NextVersion: in.NextVersion, Body: body}, nil, err
		},
		func(ctx context.Context, s step.Step, p draftPayload, by string) error {
			return defstore.CreateDraft(ctx, s, p.Tenant, p.DefinitionID, []byte(p.Body), by)
		})
	if err != nil {
		return nil, err
	}
	update, err := draftDefine(UpdateDraftActionID, AuditDraftUpdated, "#/components/schemas/WorkflowDefinitionUpdateInput",
		func(ctx context.Context, tx dbstore.Tx, tenant string, in updateDraftInput) (draftPayload, *definitions.Draft, error) {
			before, err := draftAt(ctx, tx, tenant, in.DefinitionID, in.Revision)
			if err != nil {
				return draftPayload{}, nil, err
			}
			body, err := draftBody(in.Definition)
			return draftPayload{DefinitionID: in.DefinitionID, Revision: in.Revision, Body: body}, before, err
		},
		func(ctx context.Context, s step.Step, p draftPayload, by string) error {
			return defstore.UpdateDraft(ctx, s, p.Tenant, p.DefinitionID, p.Revision, []byte(p.Body), by)
		})
	if err != nil {
		return nil, err
	}
	remove, err := draftDefine(DeleteDraftActionID, AuditDraftDeleted, "#/components/schemas/WorkflowDefinitionDeleteInput",
		func(ctx context.Context, tx dbstore.Tx, tenant string, in deleteDraftInput) (draftPayload, *definitions.Draft, error) {
			before, err := draftAt(ctx, tx, tenant, in.DefinitionID, in.Revision)
			return draftPayload{DefinitionID: in.DefinitionID, Revision: in.Revision}, before, err
		},
		func(ctx context.Context, s step.Step, p draftPayload, _ string) error {
			return defstore.DeleteDraft(ctx, s, p.Tenant, p.DefinitionID, p.Revision)
		})
	if err != nil {
		return nil, err
	}
	return []operation.Action{create, update, remove}, nil
}
