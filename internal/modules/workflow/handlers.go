package workflow

import (
	"context"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	"github.com/skenzeriq/activediq/internal/modules/workflow/alerts"
	"github.com/skenzeriq/activediq/internal/modules/workflow/api"
	"github.com/skenzeriq/activediq/internal/modules/workflow/approvers"
	"github.com/skenzeriq/activediq/internal/modules/workflow/definitions"
	"github.com/skenzeriq/activediq/internal/modules/workflow/requests"
	"github.com/skenzeriq/activediq/internal/modules/workflow/store"
	"github.com/skenzeriq/activediq/internal/platform/apihost"
	"github.com/skenzeriq/activediq/internal/platform/apihost/apitypes"
	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authn"
	"github.com/skenzeriq/activediq/internal/platform/authn/tenantref"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
	dbstore "github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// pageSize is the contract's default and largest page.
const pageSize = 50

// Handlers implements the generated Handlers of the workflow tag. Who may see a Request is
// the store's party predicate; these handlers only say who the viewer is, ask the store and encode.
//
// Approve and reject are in decide.go, withdraw in withdraw.go, resubmit in resubmit.go. Retry answers 501
// (writes.go), and every Request says canRetryFailedItems false for as long, so the console offers no
// control that cannot work.
type Handlers struct {
	DB    *dbstore.DB          // nil refuses every call
	Authz operation.Authorizer // nil refuses every call
	Log   *slog.Logger         // nil: slog.Default()
	// Scopes yields the viewer's directory read scope for the container of a create; nil names no container.
	Scopes rbac.ReadScopeProducer
	Audit  audit.Sink // nil refuses the alert writes
	// AlertNotice mails the other admins when alerting is reduced; unwired, a reduction fails.
	AlertNotice alerts.Notice
	// Runner runs the definition Actions and the switch-off drain; nil refuses both.
	Runner *operation.Runner
	// Kernel is the operation runner as the decisions and withdraw see it; nil answers them 501.
	Kernel Kernel
	// Status says whether an approver's account is active; nil refuses every approval.
	Status approvers.AccountStatus
	// FreshStepUp answers whether the session is inside the step-up window (nil: never).
	FreshStepUp func(ctx context.Context, t tenant.ID, sessionID string) (bool, error)
	// Pinned reads a Request's definition version; nil is defstore.Pinned.
	Pinned func(ctx context.Context, tx dbstore.Tx, tenant, id string, version int) (definitions.Published, error)
}

func (h *Handlers) fail(what string, err error) error {
	var p *apitypes.Problem
	if errors.As(err, &p) {
		return p
	}
	l := h.Log
	if l == nil {
		l = slog.Default()
	}
	l.Error("workflow: "+what, "error", err)
	return apitypes.Internal("")
}

func coded(p *apitypes.Problem, in, pointer, code string) *apitypes.Problem {
	var e apitypes.Errors
	e.Add(in, jsontext.Pointer(pointer), code, "")
	return p.WithErrors(&e)
}

// noSuchRequest is the one answer for a missing id and for a caller who is not a party (FR-25).
func noSuchRequest() *apitypes.Problem { return apitypes.NotFound("no such request") }

// viewer derives who asks from the authenticated console session, never from the request.
func (h *Handlers) viewer(ctx context.Context) (tenant.ID, requests.Viewer, error) {
	var none tenant.ID
	p, ok := apihost.PrincipalFrom(ctx)
	if !ok || p.ID == "" || p.Kind != apihost.KindSession {
		return none, requests.Viewer{}, apitypes.Forbidden("")
	}
	tid, err := tenantref.TenantFromText(p.Tenant)
	if err != nil {
		return none, requests.Viewer{}, apitypes.Forbidden("")
	}
	if h.DB == nil || h.Authz == nil {
		return none, requests.Viewer{}, h.fail("not wired", errors.New("no store or authorizer"))
	}
	chain := humanChain(p.ID)
	target := authority.TargetRef{Class: rbac.TargetClassTenant, GUID: tid.String()}
	actx := authority.WithAuthorityFactor(authority.WithTenant(ctx, tid.String()), p.AuthorityFactor)
	err = h.Authz.Authorize(actx, chain, AdminPermission, target, authority.Facts{})
	if err != nil && !errors.Is(err, rbac.ErrDenied) {
		return none, requests.Viewer{}, h.fail("check permission", err)
	}
	return tid, requests.Viewer{Tenant: tid.String(), Principal: p.ID, Admin: err == nil}, nil
}

// read runs fn in one tenant transaction, after the switch: off answers 404 feature_disabled.
func (h *Handlers) read(ctx context.Context, tid tenant.ID, what string, fn func(context.Context, dbstore.Tx) error) error {
	err := h.DB.WithTenant(ctx, tid, func(ctx context.Context, tx dbstore.Tx) error {
		on, err := store.Enabled(ctx, tx, tid.String())
		if err != nil {
			return err
		}
		if !on {
			return coded(apitypes.NotFound("approval workflows are off"), apitypes.InPath, "", "feature_disabled")
		}
		return fn(ctx, tx)
	})
	if err != nil {
		return h.fail(what, err)
	}
	return nil
}

// GetWorkflowSettings implements api.Handlers. It answers whatever the switch says.
func (h *Handlers) GetWorkflowSettings(ctx context.Context, _ api.GetWorkflowSettingsInput) (api.GetWorkflowSettingsOutput, error) {
	tid, v, err := h.viewer(ctx)
	if err != nil {
		return nil, err
	}
	var out api.WorkflowSettings
	err = h.DB.WithTenant(ctx, tid, func(ctx context.Context, tx dbstore.Tx) error {
		s, err := store.ReadSettings(ctx, tx, v)
		if err != nil {
			return err
		}
		out.Enabled = s.Enabled
		n, err := alerts.Attention(ctx, tx, v)
		if err != nil {
			return err
		}
		attention := int64(n)
		out.Attention = &attention
		if s.ChangedAt == nil || s.ChangedTo == nil {
			return nil
		}
		names, err := authn.DisplayNames(ctx, tx, tid, []string{s.ChangedBy})
		if err != nil {
			return err
		}
		actor, err := person(s.ChangedBy, names)
		if err != nil {
			return err
		}
		dir := api.WorkflowSwitchDirection("off")
		if *s.ChangedTo {
			dir = "on"
		}
		out.LastChange = &api.WorkflowSettingsChange{Direction: dir, At: apitypes.NewTimestamp(*s.ChangedAt),
			ActorAccountID: actor.AccountID, ActorDisplayName: actor.DisplayName, DrainedCount: int64(s.DrainedCount)}
		return nil
	})
	if errors.Is(err, requests.ErrForbidden) {
		return nil, apitypes.Forbidden("")
	}
	if err != nil {
		return nil, h.fail("read settings", err)
	}
	return api.GetWorkflowSettings200{Body: out}, nil
}

// ListRequests implements api.Handlers.
func (h *Handlers) ListRequests(ctx context.Context, in api.ListRequestsInput) (api.ListRequestsOutput, error) {
	tid, v, err := h.viewer(ctx)
	if err != nil {
		return nil, err
	}
	o, err := listOptions(in)
	if err != nil {
		return nil, err
	}
	out := api.RequestPage{Items: []api.RequestSummary{}, Kinds: []api.RequestKind{}}
	var listed []store.Request
	err = h.read(ctx, tid, "list requests", func(ctx context.Context, tx dbstore.Tx) error {
		page, err := store.List(ctx, tx, v, o)
		switch {
		case errors.Is(err, requests.ErrForbidden):
			return apitypes.Forbidden("the all box needs workflow.admin")
		case errors.Is(err, store.ErrBadCursor):
			return badCursor()
		case err != nil:
			return err
		}
		listed = page.Items
		if out.Items, err = summaries(ctx, tx, tid, v, page.Items); err != nil {
			return err
		}
		out.Total = int64(page.Total)
		for _, k := range page.Kinds {
			out.Kinds = append(out.Kinds, api.RequestKind{ActionID: k, ActionName: actionTitle(k)})
		}
		if page.Next != nil {
			c, err := encodeCursor(listCursor{Field: page.Next.Sort.Field, Desc: page.Next.Sort.Desc, Key: page.Next.Key, Number: page.Next.Number})
			if err != nil {
				return err
			}
			out.NextCursor = &c
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if err := h.markDecidable(ctx, tid, v, listed, out.Items); err != nil {
		return nil, err
	}
	return api.ListRequests200{Body: out}, nil
}

func badCursor() *apitypes.Problem {
	return coded(apitypes.Validation("the cursor is not valid for this list"), apitypes.InQuery, "cursor", "bad_cursor")
}

func listOptions(in api.ListRequestsInput) (store.ListOptions, error) {
	o := store.ListOptions{Box: requests.Box(in.Box), Limit: pageSize}
	if in.State != nil {
		o.State = requests.State(*in.State)
	}
	if in.Priority != nil {
		o.Priority = string(*in.Priority)
	}
	if in.Kind != nil {
		o.Kind = *in.Kind
	}
	if in.Q != nil {
		if strings.ContainsRune(*in.Q, 0) {
			return o, coded(apitypes.Validation("the search text holds a NUL character"), apitypes.InQuery, "q", "invalid")
		}
		o.Search = *in.Q
		o.SearchKinds = kindsTitled(o.Search)
	}
	sort := ""
	if in.Sort != nil {
		sort = *in.Sort
	}
	s, ok := requests.ParseSort(sort)
	if !ok {
		return o, coded(apitypes.Validation("unknown sort"), apitypes.InQuery, "sort", "unknown_sort")
	}
	o.Sort = s
	if in.Limit != nil {
		o.Limit = int(*in.Limit)
	}
	if in.Cursor != nil {
		c, err := decodeListCursor(string(*in.Cursor))
		if err != nil {
			return o, badCursor()
		}
		o.After = c
	}
	return o, nil
}

// GetRequestCounts implements api.Handlers.
func (h *Handlers) GetRequestCounts(ctx context.Context, _ api.GetRequestCountsInput) (api.GetRequestCountsOutput, error) {
	tid, v, err := h.viewer(ctx)
	if err != nil {
		return nil, err
	}
	var out api.RequestCounts
	err = h.read(ctx, tid, "count requests", func(ctx context.Context, tx dbstore.Tx) error {
		c, err := store.Counts(ctx, tx, v)
		if err != nil {
			return err
		}
		out.ToApprove, out.Mine = int64(c[requests.BoxToApprove]), int64(c[requests.BoxMine])
		if n, ok := c[requests.BoxAll]; ok {
			all := int64(n)
			out.All = &all
		}
		unseen, err := alerts.Attention(ctx, tx, v)
		if err != nil {
			return err
		}
		attention := int64(unseen)
		out.Attention = &attention
		return nil
	})
	if err != nil {
		return nil, err
	}
	return api.GetRequestCounts200{Body: out}, nil
}

// party returns the Request the viewer is a party to; every other id is the one 404.
func party(ctx context.Context, tx dbstore.Tx, v requests.Viewer, id apitypes.UUID) (store.Request, error) {
	r, err := store.Get(ctx, tx, v, id.String())
	if errors.Is(err, store.ErrNotFound) {
		return store.Request{}, noSuchRequest()
	}
	return r, err
}

// GetRequest implements api.Handlers.
func (h *Handlers) GetRequest(ctx context.Context, in api.GetRequestInput) (api.GetRequestOutput, error) {
	tid, v, err := h.viewer(ctx)
	if err != nil {
		return nil, err
	}
	out, err := h.requestDetail(ctx, tid, v, in.RequestID)
	if err != nil {
		return nil, err
	}
	return api.GetRequest200{Body: out}, nil
}

// requestDetail is the Request page as the viewer may see it now.
func (h *Handlers) requestDetail(ctx context.Context, tid tenant.ID, v requests.Viewer, id apitypes.UUID) (api.RequestDetail, error) {
	var out api.RequestDetail
	var req store.Request
	err := h.read(ctx, tid, "read request", func(ctx context.Context, tx dbstore.Tx) (err error) {
		if req, err = party(ctx, tx, v, id); err != nil {
			return err
		}
		if out, err = detail(ctx, tx, tid, v, req); err != nil {
			return err
		}
		out.Alert, err = h.requestAlert(ctx, tx, tid, v, req.ID)
		if errors.Is(err, alerts.ErrNoAlert) {
			return nil
		}
		return err
	})
	if err != nil {
		return out, err
	}
	rows := []api.RequestSummary{out.Request}
	if err := h.markDecidable(ctx, tid, v, []store.Request{req}, rows); err != nil {
		return out, err
	}
	out.Request = rows[0]
	return out, nil
}

func detail(ctx context.Context, tx dbstore.Tx, tid tenant.ID, v requests.Viewer, r store.Request) (api.RequestDetail, error) {
	var out api.RequestDetail
	rows, err := summaries(ctx, tx, tid, v, []store.Request{r})
	if err != nil {
		return out, err
	}
	out = api.RequestDetail{Request: rows[0], PlanHash: r.PlanHash, PlanCounts: []api.PlanCount{}, Decisions: []api.RequestDecision{},
		PreviousRequestID: optionalUUID(r.PreviousRequestID)}
	if r.Outcome != requests.OutcomeNone {
		o := api.RequestOutcome(r.Outcome)
		out.Outcome = &o
	}
	if r.DefinitionVersion > 0 {
		n := int64(r.DefinitionVersion)
		out.DefinitionVersion = &n
	}
	counts := map[api.RequestItemEffect]int64{}
	err = operation.WalkPlan(ctx, tx, tid, r.OperationID, -1, func(row operation.PlanRow) bool {
		if row.State == operation.ItemBlocked {
			out.BlockedCount++
			return true
		}
		counts[effectOf(row)]++
		if irreversible(row) {
			out.IrreversibleCount++
		}
		return true
	})
	if err != nil {
		return out, err
	}
	for _, e := range effectOrder {
		if n := counts[e]; n > 0 {
			out.PlanCounts = append(out.PlanCounts, api.PlanCount{Effect: e, Count: n})
		}
	}
	decisions, err := store.Decisions(ctx, tx, v, r.ID)
	if err != nil {
		return out, err
	}
	ids := make([]string, 0, len(decisions))
	for _, d := range decisions {
		ids = append(ids, d.Decider)
	}
	names, err := authn.DisplayNames(ctx, tx, tid, ids)
	if err != nil {
		return out, err
	}
	// The contract carries at most 200; the newest are the ones that explain the state.
	if len(decisions) > 200 {
		decisions = decisions[len(decisions)-200:]
	}
	for _, d := range decisions {
		who, err := person(d.Decider, names)
		if err != nil {
			return out, err
		}
		rec := api.RequestDecision{Decision: api.RequestDecisionKind(d.Decision), StageIndex: int64(max(d.Stage, 1)), Decider: who,
			DecidedAt: apitypes.NewTimestamp(d.DecidedAt), PlanHash: d.PlanHash}
		if d.Comment != "" {
			c := d.Comment
			rec.Comment = &c
		}
		out.Decisions = append(out.Decisions, rec)
	}
	return out, nil
}

// ListRequestItems implements api.Handlers.
func (h *Handlers) ListRequestItems(ctx context.Context, in api.ListRequestItemsInput) (api.ListRequestItemsOutput, error) {
	tid, v, err := h.viewer(ctx)
	if err != nil {
		return nil, err
	}
	after, limit := -1, pageSize
	if in.Limit != nil {
		limit = int(*in.Limit)
	}
	if in.Cursor != nil {
		if after, err = decodeItemCursor(string(*in.Cursor)); err != nil {
			return nil, badCursor()
		}
	}
	out := api.RequestItemPage{Items: []api.RequestItem{}}
	err = h.read(ctx, tid, "list request items", func(ctx context.Context, tx dbstore.Tx) error {
		r, err := party(ctx, tx, v, in.RequestID)
		if err != nil {
			return err
		}
		more := false
		var convert error
		parents := map[int64]containerRef{}
		err = operation.WalkPlan(ctx, tx, tid, r.OperationID, after, func(row operation.PlanRow) bool {
			if in.Effect != nil && string(effectOf(row)) != string(*in.Effect) {
				return true
			}
			if len(out.Items) == limit {
				more = true
				return false
			}
			item, err := requestItem(row)
			if err != nil {
				convert = err
				return false
			}
			out.Items = append(out.Items, item)
			if item.Effect == "create" && row.Target.Parent != "" {
				parents[item.Index] = containerRef{connection: row.Target.Connection, object: row.Target.Parent}
			}
			return true
		})
		if err := errors.Join(err, convert); err != nil {
			return err
		}
		// Read after the walk: its rows hold the transaction's connection until it returns.
		refs := make([]containerRef, 0, len(parents))
		for _, ref := range parents {
			if !slices.Contains(refs, ref) {
				refs = append(refs, ref)
			}
		}
		names, err := h.containers(ctx, tx, tid, v.Principal, refs)
		if err != nil {
			return err
		}
		for i := range out.Items {
			if dn := names[parents[out.Items[i].Index]]; dn != "" {
				dn = clip(dn, 2048)
				out.Items[i].Container = &dn
			}
		}
		if more {
			last := int(out.Items[len(out.Items)-1].Index)
			c, err := encodeCursor(itemCursor{After: &last})
			if err != nil {
				return err
			}
			out.NextCursor = &c
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return api.ListRequestItems200{Body: out}, nil
}

func requestItem(row operation.PlanRow) (api.RequestItem, error) {
	out := api.RequestItem{Index: int64(row.Item), Effect: effectOf(row), Irreversible: irreversible(row),
		Blocked: row.State == operation.ItemBlocked, TargetName: targetName(row)}
	if out.Blocked && row.Reason != "" {
		reason := row.Reason
		out.BlockedReason = &reason
	}
	if upn := planned(row, "userPrincipalName"); upn != "" {
		upn = clip(upn, 1024)
		out.UserPrincipalName = &upn
	}
	// A create has no object yet, so it links to none.
	if out.Effect != "create" {
		out.TargetObjectGUID = optionalUUID(row.Target.GUID)
	}
	out.ConnectionID = optionalUUID(row.Target.Connection)
	return out, nil
}

// summaries turns stored Requests the viewer is a party to into rows.
func summaries(ctx context.Context, tx dbstore.Tx, tid tenant.ID, v requests.Viewer, rs []store.Request) ([]api.RequestSummary, error) {
	ops := make([]string, 0, len(rs))
	var ids []string
	for _, r := range rs {
		ops = append(ops, r.OperationID)
		ids = append(append(ids, r.RequesterID), r.CurrentAssignees...)
	}
	heads, err := operation.PlanHeaders(ctx, tx, tid, ops)
	if err != nil {
		return nil, err
	}
	slices.Sort(ids)
	names, err := authn.DisplayNames(ctx, tx, tid, slices.Compact(ids))
	if err != nil {
		return nil, err
	}
	out := make([]api.RequestSummary, 0, len(rs))
	for _, r := range rs {
		row, err := summary(v, r, heads[r.OperationID], names)
		if err != nil {
			return nil, fmt.Errorf("request %s: %w", r.ID, err)
		}
		out = append(out, row)
	}
	return out, nil
}

func summary(v requests.Viewer, r store.Request, head operation.PlanHeader, names map[string]string) (api.RequestSummary, error) {
	id, err := parseUUID(r.ID)
	if err != nil {
		return api.RequestSummary{}, err
	}
	op, err := parseUUID(r.OperationID)
	if err != nil {
		return api.RequestSummary{}, err
	}
	requester, err := person(r.RequesterID, names)
	if err != nil {
		return api.RequestSummary{}, err
	}
	out := api.RequestSummary{RequestID: id, Number: r.Number, ActionID: r.ActionID, ActionName: actionTitle(r.ActionID), State: api.RequestState(r.State),
		Priority: api.RequestPriority(r.Priority), LinkedOperationID: op, ItemCount: int64(head.Items), Requester: requester,
		Stage: stageOf(v, r), Assignees: []api.PersonRef{}, SubmittedAt: apitypes.NewTimestamp(r.CreatedAt)}
	for _, a := range r.CurrentAssignees[:min(len(r.CurrentAssignees), 100)] {
		p, err := person(a, names)
		if err != nil {
			return api.RequestSummary{}, err
		}
		out.Assignees = append(out.Assignees, p)
	}
	if r.Outcome != requests.OutcomeNone {
		o := api.RequestOutcome(r.Outcome)
		out.Outcome = &o
	}
	if r.DueAt != nil {
		t := apitypes.NewTimestamp(*r.DueAt)
		out.DueAt = &t
	}
	if head.ValidUntil != nil {
		t := apitypes.NewTimestamp(*head.ValidUntil)
		out.PlanValidUntil = &t
	}
	return out, nil
}

// stageOf names the stage by what the state asks for: no definition is stored yet to name it.
func stageOf(v requests.Viewer, r store.Request) api.RequestStage {
	s := api.RequestStage{Index: int64(max(r.Stage, 1)), Name: "Approval", Kind: "approval"}
	switch r.State {
	case requests.StateInReview:
		s.Name, s.Kind = "Review", "review"
	case requests.StateAwaitingRun:
		s.Name, s.Kind = "Run", "execute"
	}
	var why map[string]string
	if jsonv2.Unmarshal(r.AssigneeReasons, &why) == nil && why[v.Principal] != "" {
		w := clip(why[v.Principal], 512)
		s.WhyAssigned = &w
	}
	return s
}

// person is an account by id and name; an id the accounts no longer name shows as itself.
func person(id string, names map[string]string) (api.PersonRef, error) {
	u, err := parseUUID(id)
	if err != nil {
		return api.PersonRef{}, err
	}
	name := names[id]
	if name == "" {
		name = id
	}
	return api.PersonRef{AccountID: u, DisplayName: clip(name, 256)}, nil
}

func parseUUID(s string) (apitypes.UUID, error) {
	u, err := apitypes.ParseUUID(s)
	if err != nil {
		return apitypes.UUID{}, fmt.Errorf("stored id is not a uuid: %w", err)
	}
	return u, nil
}

func optionalUUID(s string) *apitypes.UUID {
	u, err := parseUUID(s)
	if err != nil {
		return nil
	}
	return &u
}
