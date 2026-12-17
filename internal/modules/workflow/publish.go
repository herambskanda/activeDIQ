package workflow

import (
	"context"
	"crypto/rand"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/skenzeriq/activediq/internal/modules/workflow/api"
	"github.com/skenzeriq/activediq/internal/modules/workflow/definitions"
	"github.com/skenzeriq/activediq/internal/modules/workflow/defstore"
	"github.com/skenzeriq/activediq/internal/modules/workflow/store"
	"github.com/skenzeriq/activediq/internal/platform/apihost"
	"github.com/skenzeriq/activediq/internal/platform/apihost/apitypes"
	"github.com/skenzeriq/activediq/internal/platform/authn/tenantref"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	dbstore "github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

func parseTenant(text string) (tenant.ID, error) { return tenantref.TenantFromText(text) }

func encodeDefinition(d definitions.Definition) (string, error) {
	b, err := definitions.Encode(d)
	return string(b), err
}

// withSessionFactor carries the session's authority factor to the runner's permission checks: without
// it a hybrid holder of workflow.define passes the route and is then denied.
func withSessionFactor(ctx context.Context) context.Context {
	p, _ := apihost.PrincipalFrom(ctx)
	return authority.WithAuthorityFactor(ctx, p.AuthorityFactor)
}

func newOperationID() step.OperationID {
	var b [16]byte
	// crypto/rand.Read does not fail.
	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return step.OperationID(fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:]))
}

// PublishWorkflowDefinition implements api.Handlers. The route asks for workflow.define and so does the
// runner, at Plan and at Apply.
func (h *Handlers) PublishWorkflowDefinition(ctx context.Context, in api.PublishWorkflowDefinitionInput) (api.PublishWorkflowDefinitionOutput, error) {
	tid, v, err := h.viewer(ctx)
	if err != nil {
		return nil, err
	}
	if h.Runner == nil {
		return nil, h.fail("publish definition", errors.New("no operation runner"))
	}
	revision, err := strconv.Atoi(strings.Trim(in.IfMatch, `"`))
	if err != nil || revision < 0 {
		return nil, apitypes.PreconditionFailed("If-Match is not a draft revision")
	}
	if err := h.read(ctx, tid, "publish definition", func(context.Context, dbstore.Tx) error { return nil }); err != nil {
		return nil, err
	}
	// Fail closed: no port, an error or a stale session all refuse before the Action is submitted.
	p, _ := apihost.PrincipalFrom(ctx)
	fresh := false
	if h.FreshStepUp != nil {
		if fresh, err = h.FreshStepUp(ctx, tid, p.SessionID); err != nil {
			return nil, h.fail("check step-up", err)
		}
	}
	// A stale step-up is still submitted: the runner refuses it and records the refusal.
	raw, err := definitions.Encode(publishInput{DefinitionID: fmt.Sprint(in.DefinitionID), Revision: revision})
	if err != nil {
		return nil, h.fail("publish definition", err)
	}
	res, err := h.Runner.RunStore(withSessionFactor(ctx), operation.Request{Tenant: tid, Actor: humanChain(v.Principal), Action: PublishActionID,
		Input: raw, Operation: newOperationID(), FreshStepUp: fresh})
	if err != nil {
		return nil, h.publishProblem(err)
	}
	var out publishOutcome
	if len(res.Steps) != 1 {
		return nil, h.fail("publish definition", errors.New("publish returned no step"))
	}
	if err := json.Unmarshal(res.Steps[0].Outcome.Payload, &out); err != nil || out.Version < 1 {
		return nil, h.fail("publish definition", errors.New("publish returned no version"))
	}
	return api.PublishWorkflowDefinition200{Body: api.PublishedWorkflowDefinition{
		DefinitionID: in.DefinitionID, Version: int64(out.Version)}}, nil
}

func (h *Handlers) publishProblem(err error) error {
	var refused *publishRefused
	switch {
	case errors.As(err, &refused):
		var e apitypes.Errors
		for _, f := range refused.findings {
			if f.Refusal {
				e.Add(apitypes.InBody, "", f.Code, "")
			}
		}
		return apitypes.Validation("the definition cannot be published").WithErrors(&e)
	case errors.Is(err, errNoManagerResolution):
		return coded(apitypes.Validation("manager assignees cannot be published by this version"), apitypes.InBody, "",
			"manager_assignee_unsupported")
	case errors.Is(err, store.ErrDisabled):
		return coded(apitypes.NotFound("approval workflows are off"), apitypes.InPath, "", "feature_disabled")
	case errors.Is(err, defstore.ErrNotFound):
		return apitypes.NotFound("no draft of this definition")
	case errors.Is(err, defstore.ErrStale):
		return apitypes.PreconditionFailed("the draft changed; read it again")
	case errors.Is(err, defstore.ErrOrderClash):
		return apitypes.Conflict("another published definition holds this order")
	case errors.Is(err, operation.ErrStaleState), errors.Is(err, operation.ErrHeld):
		return apitypes.Conflict("the publish could not run; read the draft again and retry")
	case errors.Is(err, operation.ErrStepUpRequired): // also an ErrDenied: keep it first
		return coded(apitypes.Forbidden("publishing needs a fresh step-up"), apitypes.InBody, "", "step_up_required")
	case errors.Is(err, operation.ErrDenied):
		return apitypes.Forbidden("")
	}
	return h.fail("publish definition", err)
}
