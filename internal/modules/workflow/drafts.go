package workflow

import (
	"context"
	"crypto/sha256"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/skenzeriq/activediq/internal/modules/workflow/api"
	"github.com/skenzeriq/activediq/internal/modules/workflow/definitions"
	"github.com/skenzeriq/activediq/internal/modules/workflow/defstore"
	"github.com/skenzeriq/activediq/internal/modules/workflow/requests"
	"github.com/skenzeriq/activediq/internal/modules/workflow/store"
	"github.com/skenzeriq/activediq/internal/platform/apihost/apitypes"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	dbstore "github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// The wire shapes of the definition operations. They reach the generated types through JSON, which
// decodes strictly, so a drift from the contract fails loudly.
type definitionWire struct {
	DefinitionID string       `json:"definitionId"`
	Draft        *draftWire   `json:"draft,omitempty"`
	Published    *versionWire `json:"published,omitempty"`
}

type draftWire struct {
	Revision   int                    `json:"revision"`
	Definition definitions.Definition `json:"definition"`
}

type versionWire struct {
	Version       int                    `json:"version"`
	ReleasesHolds bool                   `json:"releasesHolds"`
	Definition    definitions.Definition `json:"definition"`
}

type summaryWire struct {
	DefinitionID     string `json:"definitionId"`
	Name             string `json:"name"`
	Order            int    `json:"order"`
	HasDraft         bool   `json:"hasDraft"`
	PublishedVersion int    `json:"publishedVersion,omitzero"`
	LatestVersion    int    `json:"latestVersion"`
}

type pageWire struct {
	Items      []summaryWire `json:"items"`
	NextCursor *string       `json:"nextCursor"`
}

type definitionCursor struct {
	Order int    `json:"o"`
	ID    string `json:"i"`
}

func convert(from, to any) error {
	raw, err := jsonv2.Marshal(from)
	if err != nil {
		return err
	}
	return jsonv2.Unmarshal(raw, to)
}

// newDefinitionID names the definition a create makes, so a retry with the same Idempotency-Key finds
// it.
func newDefinitionID(tid tenant.ID, requester, key string) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{"activediq/workflow/definition/v1", tid.String(), requester, key}, "\x00")))
	b := sum[:16]
	b[6] = b[6]&0x0f | 0x80
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func draftETag(revision int) string { return `"` + strconv.Itoa(revision) + `"` }

func ifMatchRevision(header string) (int, error) {
	n, err := strconv.Atoi(strings.Trim(header, `"`))
	if err != nil || n < 1 || n > math.MaxInt32 {
		return 0, apitypes.PreconditionFailed("If-Match is not a draft revision")
	}
	return n, nil
}

func (h *Handlers) definition(ctx context.Context, tid tenant.ID, id string) (api.WorkflowDefinitionDetail, string, error) {
	var out api.WorkflowDefinitionDetail
	var tag string
	err := h.read(ctx, tid, "read definition", func(ctx context.Context, tx dbstore.Tx) error {
		d, err := defstore.Get(ctx, tx, tid.String(), id)
		if errors.Is(err, defstore.ErrNotFound) {
			return apitypes.NotFound("no such definition")
		}
		if err != nil {
			return err
		}
		w, revision := definitionWire{DefinitionID: id}, 0
		if d.Draft != nil {
			revision = d.Draft.Revision
			w.Draft = &draftWire{Revision: revision, Definition: d.Draft.Definition}
		}
		if p := d.Published; p != nil {
			w.Published = &versionWire{Version: p.Version, ReleasesHolds: p.ReleasesHolds, Definition: p.Definition}
		}
		tag = draftETag(revision)
		return convert(w, &out)
	})
	return out, tag, err
}

// GetWorkflowDefinition implements api.Handlers.
func (h *Handlers) GetWorkflowDefinition(ctx context.Context, in api.GetWorkflowDefinitionInput) (api.GetWorkflowDefinitionOutput, error) {
	tid, _, err := h.viewer(ctx)
	if err != nil {
		return nil, err
	}
	body, tag, err := h.definition(ctx, tid, fmt.Sprint(in.DefinitionID))
	if err != nil {
		return nil, err
	}
	return api.GetWorkflowDefinition200{Body: body, ETag: tag}, nil
}

// ListWorkflowDefinitions implements api.Handlers.
func (h *Handlers) ListWorkflowDefinitions(ctx context.Context, in api.ListWorkflowDefinitionsInput) (api.ListWorkflowDefinitionsOutput, error) {
	tid, _, err := h.viewer(ctx)
	if err != nil {
		return nil, err
	}
	limit := pageSize
	if in.Limit != nil && *in.Limit > 0 && *in.Limit < pageSize {
		limit = int(*in.Limit)
	}
	var after *defstore.After
	if in.Cursor != nil {
		var c definitionCursor
		err := decodeCursor(string(*in.Cursor), &c)
		if _, uerr := parseUUID(c.ID); err != nil || uerr != nil || c.Order < 0 || c.Order > math.MaxInt32 {
			return nil, badCursor()
		}
		after = &defstore.After{Order: c.Order, ID: c.ID}
	}
	var out api.WorkflowDefinitionPage
	err = h.read(ctx, tid, "list definitions", func(ctx context.Context, tx dbstore.Tx) error {
		// One row more than the page says whether there is a next one.
		rows, err := defstore.List(ctx, tx, tid.String(), after, limit+1)
		if err != nil {
			return err
		}
		page := pageWire{Items: []summaryWire{}}
		if len(rows) > limit {
			rows = rows[:limit]
			last := rows[limit-1]
			c, err := encodeCursor(definitionCursor{Order: last.Order, ID: last.ID})
			if err != nil {
				return err
			}
			page.NextCursor = &c
		}
		for _, r := range rows {
			page.Items = append(page.Items, summaryWire{DefinitionID: r.ID, Name: r.Name, Order: r.Order,
				HasDraft: r.HasDraft, PublishedVersion: r.PublishedVersion, LatestVersion: r.LatestVersion})
		}
		return convert(page, &out)
	})
	if err != nil {
		return nil, err
	}
	return api.ListWorkflowDefinitions200{Body: out}, nil
}

// writer is the common start of a draft write: the session's viewer, a runner and the switch on.
func (h *Handlers) writer(ctx context.Context, what string) (tenant.ID, requests.Viewer, error) {
	tid, v, err := h.viewer(ctx)
	if err != nil {
		return tid, v, err
	}
	if h.Runner == nil {
		return tid, v, h.fail(what, errors.New("no operation runner"))
	}
	return tid, v, h.read(ctx, tid, what, func(context.Context, dbstore.Tx) error { return nil })
}

// runDraft submits a draft Action: the runner checks the permission, gates, audits and writes.
func (h *Handlers) runDraft(ctx context.Context, tid tenant.ID, v requests.Viewer, action operation.ActionID, input any) error {
	raw, err := jsonv2.Marshal(input)
	if err != nil {
		return err
	}
	_, err = h.Runner.RunStore(withSessionFactor(ctx), operation.Request{Tenant: tid, Actor: humanChain(v.Principal), Action: action,
		Input: raw, Operation: newOperationID()})
	return err
}

func (h *Handlers) draftProblem(err error) error {
	switch {
	case errors.Is(err, errBadDraft), errors.Is(err, definitions.ErrBadBody):
		return apitypes.Validation("the draft needs a name and an order in range")
	case errors.Is(err, store.ErrDisabled):
		return coded(apitypes.NotFound("approval workflows are off"), apitypes.InPath, "", "feature_disabled")
	case errors.Is(err, defstore.ErrNotFound):
		return apitypes.NotFound("no draft of this definition")
	case errors.Is(err, defstore.ErrStale):
		return apitypes.PreconditionFailed("the draft changed; read it again")
	case errors.Is(err, defstore.ErrDraftExists):
		return apitypes.Conflict("the definition already has a draft")
	case errors.Is(err, operation.ErrStaleState), errors.Is(err, operation.ErrHeld):
		return apitypes.Conflict("the change could not run; read the draft again and retry")
	case errors.Is(err, operation.ErrDenied):
		return apitypes.Forbidden("")
	}
	return h.fail("change draft", err)
}

// CreateWorkflowDefinitionDraft implements api.Handlers.
func (h *Handlers) CreateWorkflowDefinitionDraft(ctx context.Context, in api.CreateWorkflowDefinitionDraftInput) (api.CreateWorkflowDefinitionDraftOutput, error) {
	tid, v, err := h.writer(ctx, "create draft")
	if err != nil {
		return nil, err
	}
	var req createDraftInput
	if err := convert(in.Body, &req); err != nil {
		return nil, h.fail("create draft", err)
	}
	req.NextVersion = req.DefinitionID != ""
	if !req.NextVersion {
		req.DefinitionID = newDefinitionID(tid, v.Principal, string(in.IdempotencyKey))
	}
	want, err := draftBody(req.Definition)
	if err != nil {
		return nil, h.draftProblem(err)
	}
	answer := func() (api.CreateWorkflowDefinitionDraftOutput, error) {
		body, tag, err := h.definition(ctx, tid, req.DefinitionID)
		if err != nil {
			return nil, err
		}
		return api.CreateWorkflowDefinitionDraft201{Body: body, ETag: tag,
			Location: "/api/v1/workflow/definitions/" + req.DefinitionID}, nil
	}
	// replay says whether the definition already holds exactly this draft. A new definition's id that
	// is taken by anything else means the key was used for another body.
	replay := func() (bool, error) {
		var same, taken bool
		err := h.read(ctx, tid, "create draft", func(ctx context.Context, tx dbstore.Tx) error {
			d, err := defstore.Get(ctx, tx, tid.String(), req.DefinitionID)
			if errors.Is(err, defstore.ErrNotFound) {
				return nil
			}
			if err != nil {
				return err
			}
			taken = true
			if d.Draft != nil {
				got, err := draftBody(d.Draft.Definition)
				if err != nil {
					return err
				}
				same = got == want
			}
			return nil
		})
		if err == nil && taken && !same && !req.NextVersion {
			return false, apitypes.IdempotencyKeyReuse("")
		}
		return same, err
	}
	if same, err := replay(); err != nil {
		return nil, err
	} else if same {
		return answer()
	}
	if err := h.runDraft(ctx, tid, v, CreateDraftActionID, req); err != nil {
		// A concurrent request with the same key may have won the insert.
		if errors.Is(err, defstore.ErrDraftExists) {
			if same, rerr := replay(); rerr != nil {
				return nil, rerr
			} else if same {
				return answer()
			}
		}
		return nil, h.draftProblem(err)
	}
	return answer()
}

// UpdateWorkflowDefinitionDraft implements api.Handlers.
func (h *Handlers) UpdateWorkflowDefinitionDraft(ctx context.Context, in api.UpdateWorkflowDefinitionDraftInput) (api.UpdateWorkflowDefinitionDraftOutput, error) {
	tid, v, err := h.writer(ctx, "update draft")
	if err != nil {
		return nil, err
	}
	revision, err := ifMatchRevision(in.IfMatch)
	if err != nil {
		return nil, err
	}
	var req updateDraftInput
	if err := convert(in.Body, &req); err != nil {
		return nil, h.fail("update draft", err)
	}
	req.DefinitionID, req.Revision = fmt.Sprint(in.DefinitionID), revision
	if err := h.runDraft(ctx, tid, v, UpdateDraftActionID, req); err != nil {
		return nil, h.draftProblem(err)
	}
	body, tag, err := h.definition(ctx, tid, req.DefinitionID)
	if err != nil {
		return nil, err
	}
	return api.UpdateWorkflowDefinitionDraft200{Body: body, ETag: tag}, nil
}

// DeleteWorkflowDefinitionDraft implements api.Handlers.
func (h *Handlers) DeleteWorkflowDefinitionDraft(ctx context.Context, in api.DeleteWorkflowDefinitionDraftInput) (api.DeleteWorkflowDefinitionDraftOutput, error) {
	tid, v, err := h.writer(ctx, "delete draft")
	if err != nil {
		return nil, err
	}
	revision, err := ifMatchRevision(in.IfMatch)
	if err != nil {
		return nil, err
	}
	req := deleteDraftInput{DefinitionID: fmt.Sprint(in.DefinitionID), Revision: revision}
	if err := h.runDraft(ctx, tid, v, DeleteDraftActionID, req); err != nil {
		return nil, h.draftProblem(err)
	}
	return api.DeleteWorkflowDefinitionDraft204{}, nil
}
