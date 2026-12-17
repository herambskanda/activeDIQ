// Package store is the PostgreSQL store of the approval-workflow Request (DM-65), its append-only
// decisions (DM-66) and the tenant's switch (workflow_settings). Migration 0136 creates the tables.
//
// Every read of Request, decision or count rows takes a requests.Viewer (FW-2) and filters in SQL with
// the party predicate of internal/modules/workflow/requests: a viewer who is not a party gets
// ErrNotFound, identical to a missing id. The predicate is written here as constants because the SQL
// argument of Exec and Query must be constant (FF-SP2); TestPredicatesMatchRequestsFragments proves the
// constants and the requests fragments select the same rows. Every value is a placeholder.
//
// Functions take the caller's transaction (store.Tx, tenant-scoped, row-level security on). The
// settings change, which the settings package drives through Begin and Commit, is in settings.go.
package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/skenzeriq/activediq/internal/modules/workflow/requests"
	dbstore "github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tablekind"
)

var (
	_ = tablekind.Declare(tablekind.Table{Name: "public.workflow_requests", Entity: "DM-65", Kind: tablekind.Tenant})
	_ = tablekind.Declare(tablekind.Table{Name: "public.workflow_approval_decisions", Entity: "DM-66", Kind: tablekind.Tenant, AppendOnly: true, NameOK: []string{"stage"}})
	// The erasable side record of a decision's free-text comment (X11).
	_ = tablekind.Declare(tablekind.Table{Name: "public.workflow_decision_comments", Entity: "DM-66", Kind: tablekind.Tenant, Bookkeeping: true})
	_ = tablekind.Declare(tablekind.Table{Name: "public.workflow_settings", Entity: "DM-65", Kind: tablekind.Tenant})
)

// Typed errors for the handler to map. ErrNotFound covers a missing id and a non-party alike.
var (
	ErrNotFound       = errors.New("workflow store: request not found")
	ErrDisabled       = errors.New("workflow store: approval workflows are off")
	ErrConflict       = errors.New("workflow store: the request changed; reload and retry")
	ErrPlanChanged    = errors.New("workflow store: the plan changed since it was read")
	ErrNotOpen        = errors.New("workflow store: the request is not awaiting a decision")
	ErrNotAssignee    = errors.New("workflow store: the caller is not a current assignee")
	ErrSelfDecision   = errors.New("workflow store: the requester cannot decide their own request")
	ErrAlreadyDecided = errors.New("workflow store: this decider already decided this stage")
	ErrBadCursor      = errors.New("workflow store: bad cursor")
	ErrLiveChild      = errors.New("workflow store: the request already has a live resubmission")
)

// Request is a stored Request (DM-65).
type Request struct {
	ID                string
	OperationID       string
	Number            int64
	ActionID          string
	RequesterID       string
	DefinitionID      string
	DefinitionVersion int
	State             requests.State
	Outcome           requests.Outcome
	EndReason         string
	Stage             int
	Priority          string
	PlanHash          string
	DueAt             *time.Time
	CurrentAssignees  []string
	FormerAssignees   []string
	AssigneeReasons   []byte // JSON object: principal id to why it was assigned
	Version           int
	CreatedAt         time.Time
	UpdatedAt         time.Time
	EndedAt           *time.Time
	// PreviousRequestID is the Request this one resubmits, or empty.
	PreviousRequestID string
}

// Snapshot is the part of the Request the pure rules read.
func (r Request) Snapshot() requests.Snapshot {
	return requests.Snapshot{State: r.State, Outcome: r.Outcome}
}

// NewRequest is what a gate hold writes (K2 OnHeld).
type NewRequest struct {
	ID                string
	OperationID       string
	ActionID          string
	RequesterID       string
	DefinitionID      string
	DefinitionVersion int
	Stage             int
	Priority          string // empty means normal
	PlanHash          string
	DueAt             *time.Time
	CurrentAssignees  []string
	AssigneeReasons   []byte // JSON object; nil means {}
	// PreviousRequestID is the Request this one resubmits; empty for a first submission.
	PreviousRequestID string
}

// requestCols is the column list every read selects, in scan order.
const requestCols = `r.id, r.operation_id, r.number, r.action_id, r.requester_id, r.definition_id, r.definition_version, r.state,
  coalesce(r.outcome, ''), coalesce(r.end_reason, ''), r.stage, r.priority, coalesce(r.plan_hash, ''), r.due_at,
  r.current_assignees, r.former_assignees, r.assignee_reasons::text, r.version, r.created_at, r.updated_at, r.ended_at,
  coalesce(r.previous_request_id::text, '')`

// The party predicate (FR-25) with fixed placeholders: $1 tenant, $2 principal, $3 holds workflow.admin.
// It is requests.PartyPredicate over requests.DefaultColumns, qualified with the table alias r.
const partyR = `r.tenant_id = $1::uuid AND ($3::boolean OR r.requester_id = $2 OR $2 = ANY(r.current_assignees) OR $2 = ANY(r.former_assignees))`

const decisionCols = `d.id, d.request_id, d.stage, d.decider, d.decision, coalesce(d.plan_hash, ''), coalesce(c.comment, ''), d.decided_at`

// decisionsByRequestQ reads one Request's decisions through the party predicate: $1 tenant, $2 principal,
// $3 admin, $4 request id, $5 limit.
const decisionsByRequestQ = `SELECT ` + decisionCols + ` FROM public.workflow_approval_decisions d
  JOIN public.workflow_requests r ON r.tenant_id = d.tenant_id AND r.id = d.request_id
  LEFT JOIN public.workflow_decision_comments c ON c.tenant_id = d.tenant_id AND c.decision_id = d.id
  WHERE d.request_id = $4::uuid AND ` + partyR + `
  ORDER BY d.decided_at, d.id LIMIT $5`

// stageDecisionsQ reads the decisions of one stage and plan hash, at the current plan revision, of a Request
// the caller has locked.
const stageDecisionsQ = `SELECT ` + decisionCols + ` FROM public.workflow_approval_decisions d
  JOIN public.workflow_requests r ON r.tenant_id = d.tenant_id AND r.id = d.request_id AND r.plan_revision = d.plan_revision
  LEFT JOIN public.workflow_decision_comments c ON c.tenant_id = d.tenant_id AND c.decision_id = d.id
  WHERE d.tenant_id = $1::uuid AND d.request_id = $2::uuid AND d.stage = $3 AND coalesce(d.plan_hash, '') = $4
  ORDER BY d.decided_at, d.id LIMIT 10000`

type scanner interface{ Scan(dest ...any) error }

func scanRequest(s scanner) (Request, error) {
	var r Request
	var state, outcome string
	var reasons string
	if err := s.Scan(&r.ID, &r.OperationID, &r.Number, &r.ActionID, &r.RequesterID, &r.DefinitionID, &r.DefinitionVersion, &state,
		&outcome, &r.EndReason, &r.Stage, &r.Priority, &r.PlanHash, &r.DueAt,
		&r.CurrentAssignees, &r.FormerAssignees, &reasons, &r.Version, &r.CreatedAt, &r.UpdatedAt, &r.EndedAt, &r.PreviousRequestID); err != nil {
		return Request{}, err
	}
	r.State, r.Outcome, r.AssigneeReasons = requests.State(state), requests.Outcome(outcome), []byte(reasons)
	return r, nil
}

func checkViewer(v requests.Viewer) error {
	if !v.Valid() {
		return requests.ErrInvalidViewer
	}
	return nil
}

// Get returns one Request the viewer is a party to; any other id is ErrNotFound.
func Get(ctx context.Context, tx dbstore.Tx, v requests.Viewer, id string) (Request, error) {
	if err := checkViewer(v); err != nil {
		return Request{}, err
	}
	const q = `SELECT ` + requestCols + ` FROM public.workflow_requests r WHERE ` + partyR + ` AND r.id = $4::uuid`
	r, err := scanRequest(tx.QueryRow(ctx, q, v.Tenant, v.Principal, v.Admin, id))
	return notFound(r, err)
}

func notFound(r Request, err error) (Request, error) {
	if err != nil {
		if dbstore.IsNoRows(err) {
			return Request{}, ErrNotFound
		}
		return Request{}, fmt.Errorf("workflow store: read request: %w", err)
	}
	return r, nil
}

// Cursor is the keyset position of a list: the sort it was read with and the last row of the previous
// page. A cursor used with another sort is ErrBadCursor.
type Cursor struct {
	Sort   requests.Sort
	Key    string // the last row's sort key, as the query computes it
	Number int64  // the tie-break
}

// ListOptions narrows and orders a box. The zero value of every member but Box means "no narrowing",
// newest first, the default page size.
type ListOptions struct {
	Box      requests.Box
	State    requests.State // "running" matches approved, awaiting_run and executing
	Priority string
	Kind     string // the Action id
	Search   string // plain text found in the number as shown or the Action id
	// SearchKinds are the Action ids whose title holds Search: a row of one of them matches too.
	SearchKinds []string
	Sort        requests.Sort
	After       *Cursor
	Limit       int
}

// Page is one page of a box.
type Page struct {
	Items []Request
	Next  *Cursor  // nil on the last page
	Total int      // every match of the box and the filters
	Kinds []string // the Action ids present in the box, whatever the filters
}

// MaxPageSize bounds a list page.
const MaxPageSize = 200

// The box and filter predicate: $1 tenant, $2 principal, $3 admin, $4 box, $5 awaiting states, then the
// optional filters, each off when empty: $6 state, $7 priority, $8 Action id, $9 search text with $10 the Action ids
// whose title holds it.
const boxR = partyR + `
    AND (($4::text = 'all')
      OR ($4::text = 'mine' AND r.requester_id = $2)
      OR ($4::text = 'to-approve' AND $2 = ANY(r.current_assignees) AND r.state = ANY($5::text[]))
      OR ($4::text = 'attention' AND EXISTS (SELECT 1 FROM public.workflow_failure_alerts f WHERE f.tenant_id = r.tenant_id
        AND f.request_id = r.id AND f.acknowledged_at IS NULL AND f.recipient_account_id::text = $2)))`

const filteredR = boxR + `
    AND ($6::text = '' OR r.state = $6
      OR ($6::text = 'running' AND r.state IN ('approved', 'awaiting_run', 'executing')))
    AND ($7::text = '' OR r.priority = $7)
    AND ($8::text = '' OR r.action_id = $8)
    AND ($9::text = '' OR strpos(lower('R-' || lpad(r.number::text, greatest(4, length(r.number::text)), '0') || ' ' || r.action_id), lower($9)) > 0
      OR r.action_id = ANY($10::text[]))`

// keyedR is the filtered box with the sort key $11 picks as column k, so one keyset serves every sort. total
// counts the whole filtered box in the same statement, before the cursor narrows it.
const keyedR = `(SELECT r.*, count(*) OVER () AS total, (CASE $11::text
      WHEN 'number' THEN lpad(r.number::text, 19, '0')
      WHEN 'kind' THEN r.action_id
      WHEN 'state' THEN r.state
      ELSE to_char(r.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS.US') END) COLLATE "C" AS k
  FROM public.workflow_requests r WHERE ` + filteredR + `) r`

// listAscQ and listDescQ add the cursor: $12 whether there is one, $13 its key, $14 its number, $15 limit.
const (
	listAscQ = `SELECT ` + requestCols + `, r.k, r.total FROM ` + keyedR + `
  WHERE NOT $12::boolean OR (r.k, r.number) > ($13::text, $14::bigint)
  ORDER BY r.k ASC, r.number ASC LIMIT $15`
	listDescQ = `SELECT ` + requestCols + `, r.k, r.total FROM ` + keyedR + `
  WHERE NOT $12::boolean OR (r.k, r.number) < ($13::text, $14::bigint)
  ORDER BY r.k DESC, r.number DESC LIMIT $15`
)

const countFilteredQ = `SELECT count(*) FROM public.workflow_requests r WHERE ` + filteredR

const boxKindsQ = `SELECT DISTINCT r.action_id FROM public.workflow_requests r WHERE ` + boxR + ` ORDER BY r.action_id LIMIT 200`

type keyed struct {
	s     scanner
	key   *string
	total *int
}

func (k keyed) Scan(dest ...any) error { return k.s.Scan(append(dest, k.key, k.total)...) }

// List returns one page of a box the viewer may see (keyset), with the total of the filtered box and the
// kinds in it. The box predicate is part of the SQL: to-approve is the viewer as current assignee of a
// Request awaiting a decision, mine the requester's own, all needs workflow.admin (requests.ErrForbidden
// otherwise). Every filter value is a placeholder.
func List(ctx context.Context, tx dbstore.Tx, v requests.Viewer, o ListOptions) (Page, error) {
	if err := checkViewer(v); err != nil {
		return Page{}, err
	}
	if err := boxAllowed(v, o.Box); err != nil {
		return Page{}, err
	}
	sort := o.Sort.OrDefault()
	limit := o.Limit
	if limit <= 0 || limit > MaxPageSize {
		limit = 50
	}
	var useCursor bool
	var curKey string
	var curNumber int64
	if o.After != nil {
		if o.After.Sort != sort || o.After.Key == "" || o.After.Number < 1 {
			return Page{}, ErrBadCursor
		}
		useCursor, curKey, curNumber = true, o.After.Key, o.After.Number
	}
	filters := []any{v.Tenant, v.Principal, v.Admin, string(o.Box), awaitingStates(), string(o.State), o.Priority, o.Kind, o.Search, o.SearchKinds}
	args := append(filters[:len(filters):len(filters)], string(sort.Field), useCursor, curKey, curNumber, limit+1)
	// One call per statement: the SQL argument must be a constant (FF-SP2).
	var rows rowSet
	var err error
	if sort.Desc {
		rows, err = tx.Query(ctx, listDescQ, args...)
	} else {
		rows, err = tx.Query(ctx, listAscQ, args...)
	}
	if err != nil {
		return Page{}, fmt.Errorf("workflow store: list requests: %w", err)
	}
	defer rows.Close()
	var items []Request
	var keys []string
	var total int
	for rows.Next() {
		var key string
		r, err := scanRequest(keyed{s: rows, key: &key, total: &total})
		if err != nil {
			return Page{}, fmt.Errorf("workflow store: scan request: %w", err)
		}
		items, keys = append(items, r), append(keys, key)
	}
	if err := rows.Err(); err != nil {
		return Page{}, fmt.Errorf("workflow store: list requests: %w", err)
	}
	rows.Close()
	p := Page{Items: items, Total: total}
	if len(items) > limit {
		p.Items = items[:limit]
		p.Next = &Cursor{Sort: sort, Key: keys[limit-1], Number: p.Items[limit-1].Number}
	}
	// A page with no row carries no total: only a cursor past the last row, or an empty box, gets here.
	if len(items) == 0 {
		if err := tx.QueryRow(ctx, countFilteredQ, filters...).Scan(&p.Total); err != nil {
			return Page{}, fmt.Errorf("workflow store: count matches: %w", err)
		}
	}
	p.Kinds, err = boxKinds(ctx, tx, filters[:5])
	if err != nil {
		return Page{}, err
	}
	return p, nil
}

func boxKinds(ctx context.Context, tx dbstore.Tx, args []any) ([]string, error) {
	rows, err := tx.Query(ctx, boxKindsQ, args...)
	if err != nil {
		return nil, fmt.Errorf("workflow store: list kinds: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			return nil, fmt.Errorf("workflow store: list kinds: %w", err)
		}
		out = append(out, k)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("workflow store: list kinds: %w", err)
	}
	return out, nil
}

// boxAllowed applies the same refusals as requests.BoxPredicate, which also yields ErrBadBox.
func boxAllowed(v requests.Viewer, box requests.Box) error {
	_, err := requests.BoxPredicate(v, box, requests.DefaultColumns, 1)
	return err
}

func awaitingStates() []string {
	return []string{string(requests.StateInReview), string(requests.StateInApproval), string(requests.StateAwaitingRun)}
}

// Counts returns the open Requests in each box the viewer may see; the all count is absent for a non-admin.
func Counts(ctx context.Context, tx dbstore.Tx, v requests.Viewer) (requests.BoxCounts, error) {
	if err := checkViewer(v); err != nil {
		return nil, err
	}
	const q = `SELECT
    count(*) FILTER (WHERE $2 = ANY(r.current_assignees) AND r.state = ANY($4::text[])),
    count(*) FILTER (WHERE r.requester_id = $2 AND r.state = ANY($5::text[])),
    count(*) FILTER (WHERE r.state = ANY($5::text[]))
  FROM public.workflow_requests r WHERE ` + partyR
	var toApprove, mine, all int
	if err := tx.QueryRow(ctx, q, v.Tenant, v.Principal, v.Admin, awaitingStates(), openStateStrings()).Scan(&toApprove, &mine, &all); err != nil {
		return nil, fmt.Errorf("workflow store: count requests: %w", err)
	}
	return requests.CountsFor(v, map[requests.Box]int{requests.BoxToApprove: toApprove, requests.BoxMine: mine, requests.BoxAll: all}), nil
}

// NeedsYou returns the viewer's to-approve total and up to five deep-link ids, most recently
// updated first (AC-49).
func NeedsYou(ctx context.Context, tx dbstore.Tx, v requests.Viewer) (requests.NeedsYou, error) {
	if err := checkViewer(v); err != nil {
		return requests.NeedsYou{}, err
	}
	const q = `SELECT r.id::text, count(*) OVER () FROM public.workflow_requests r
  WHERE ` + partyR + ` AND $2 = ANY(r.current_assignees) AND r.state = ANY($4::text[])
  ORDER BY r.updated_at DESC, r.id DESC LIMIT $5`
	rows, err := tx.Query(ctx, q, v.Tenant, v.Principal, v.Admin, awaitingStates(), requests.MaxNeedsYouLinks)
	if err != nil {
		return requests.NeedsYou{}, fmt.Errorf("workflow store: needs-you: %w", err)
	}
	defer rows.Close()
	var ids []string
	var total int
	for rows.Next() {
		var id string
		if err := rows.Scan(&id, &total); err != nil {
			return requests.NeedsYou{}, fmt.Errorf("workflow store: needs-you: %w", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return requests.NeedsYou{}, fmt.Errorf("workflow store: needs-you: %w", err)
	}
	return requests.NeedsYouFrom(total, ids), nil
}

// Create writes the Request a gate hold opens (K2 OnHeld), in the hold's transaction. It takes the
// tenant's switch row FOR SHARE and refuses with ErrDisabled when the switch is off, so a submit cannot
// race a switch-off drain. A repeated hold for the same operation is idempotent: the existing Request
// is kept and created is false. The id of the stored Request is returned, never its content.
func Create(ctx context.Context, tx dbstore.Tx, tenant string, n NewRequest) (id string, created bool, err error) {
	if tenant == "" || n.ID == "" || n.OperationID == "" || n.ActionID == "" || n.RequesterID == "" || n.DefinitionID == "" || n.DefinitionVersion < 1 {
		return "", false, fmt.Errorf("workflow store: create request: missing field")
	}
	// The switch row is taken exclusively from the start: it serialises with a switch-off drain, and the
	// number is counted on it (taking it shared first and then writing would deadlock two submits).
	const lock = `SELECT workflow_enabled FROM public.workflow_settings WHERE tenant_id = $1::uuid FOR NO KEY UPDATE`
	var on bool
	if err := tx.QueryRow(ctx, lock, tenant).Scan(&on); err != nil && !dbstore.IsNoRows(err) {
		return "", false, fmt.Errorf("workflow store: create request: lock switch: %w", err)
	}
	if !on {
		return "", false, ErrDisabled
	}
	const existing = `SELECT id::text FROM public.workflow_requests WHERE tenant_id = $1::uuid AND operation_id = $2::uuid`
	switch err := tx.QueryRow(ctx, existing, tenant, n.OperationID).Scan(&id); {
	case err == nil:
		return id, false, nil
	case !dbstore.IsNoRows(err):
		return "", false, fmt.Errorf("workflow store: create request: read existing: %w", err)
	}
	const next = `UPDATE public.workflow_settings SET last_request_number = last_request_number + 1
  WHERE tenant_id = $1::uuid RETURNING last_request_number`
	var number int64
	if err := tx.QueryRow(ctx, next, tenant).Scan(&number); err != nil {
		return "", false, fmt.Errorf("workflow store: create request: number: %w", err)
	}
	prio := n.Priority
	if prio == "" {
		prio = "normal"
	}
	reasons := n.AssigneeReasons
	if reasons == nil {
		reasons = []byte("{}")
	}
	assignees := n.CurrentAssignees
	if assignees == nil {
		assignees = []string{}
	}
	const ins = `INSERT INTO public.workflow_requests
  (tenant_id, id, operation_id, requester_id, definition_id, definition_version, state, stage, priority, plan_hash,
   due_at, current_assignees, assignee_reasons, number, action_id, previous_request_id)
  VALUES ($1::uuid, $2::uuid, $3::uuid, $4, $5, $6, 'submitted', $7, $8, NULLIF($9, ''), $10, $11::text[], $12::jsonb, $13, $14,
    NULLIF($15, '')::uuid)`
	if _, err := tx.Exec(ctx, ins, tenant, n.ID, n.OperationID, n.RequesterID, n.DefinitionID, n.DefinitionVersion, n.Stage, prio,
		n.PlanHash, n.DueAt, assignees, string(reasons), number, n.ActionID, n.PreviousRequestID); err != nil {
		if _, _, c := dbstore.SQLConstraint(err); c == "workflow_requests_one_live_child" {
			return "", false, ErrLiveChild
		}
		return "", false, fmt.Errorf("workflow store: create request: %w", err)
	}
	return n.ID, true, nil
}

// Move is one state change of a Request.
type Move struct {
	ID        string
	Version   int // the version the caller read; a stale one is ErrConflict
	To        requests.State
	Outcome   requests.Outcome // only for closed
	EndReason string           // only for rejected, cancelled, withdrawn, expired
	Stage     int
	PlanHash  string // empty keeps the stored hash
}

// MoveTo locks the Request FOR UPDATE and applies one state change the pure state machine allows
// (requests.Transition) and the outcome rules accept, bumping the version. It returns ErrConflict when
// the stored version is not the caller's, and wraps requests.ErrBadTransition when the edge is not
// allowed. A caller on a decision path takes the switch row first (shareSwitch), as Decide does.
// System paths (the gate callbacks, ExpireRequest) call it with the tenant; it returns no row.
func MoveTo(ctx context.Context, tx dbstore.Tx, tenant string, m Move) error {
	const lock = `SELECT state, version FROM public.workflow_requests WHERE tenant_id = $1::uuid AND id = $2::uuid FOR UPDATE`
	var from string
	var ver int
	if err := tx.QueryRow(ctx, lock, tenant, m.ID).Scan(&from, &ver); err != nil {
		if dbstore.IsNoRows(err) {
			return ErrNotFound
		}
		return fmt.Errorf("workflow store: lock request: %w", err)
	}
	if ver != m.Version {
		return ErrConflict
	}
	if _, err := requests.Transition(requests.State(from), m.To); err != nil {
		return err
	}
	snap := requests.Snapshot{State: m.To, Outcome: m.Outcome}
	if err := snap.Validate(); err != nil {
		return err
	}
	const upd = `UPDATE public.workflow_requests SET state = $3, outcome = NULLIF($4, ''), end_reason = NULLIF($5, ''),
  stage = $6, plan_hash = coalesce(NULLIF($7, ''), plan_hash), version = version + 1, updated_at = now(),
  ended_at = CASE WHEN $8::boolean THEN now() ELSE ended_at END
  WHERE tenant_id = $1::uuid AND id = $2::uuid`
	if _, err := tx.Exec(ctx, upd, tenant, m.ID, string(m.To), string(m.Outcome), m.EndReason, m.Stage, m.PlanHash, !m.To.Open()); err != nil {
		return fmt.Errorf("workflow store: move request: %w", err)
	}
	return nil
}

// SetAssignees replaces the current assignees; everyone who was current and is not in the new list
// becomes a former assignee, who stays a party for reading (FR-25). The Request is locked FOR UPDATE; a
// caller on a decision path takes the switch row first (shareSwitch), as Decide does.
func SetAssignees(ctx context.Context, tx dbstore.Tx, tenant, id string, version int, current []string, reasons []byte) error {
	if current == nil {
		current = []string{}
	}
	if reasons == nil {
		reasons = []byte("{}")
	}
	const upd = `UPDATE public.workflow_requests SET
  former_assignees = ARRAY(SELECT DISTINCT p FROM unnest(former_assignees || current_assignees) p WHERE p <> ALL($4::text[])),
  current_assignees = $4::text[], assignee_reasons = $5::jsonb, version = version + 1, updated_at = now()
  WHERE tenant_id = $1::uuid AND id = $2::uuid AND version = $3 AND state = ANY($6::text[])`
	tag, err := tx.Exec(ctx, upd, tenant, id, version, current, string(reasons), openStateStrings())
	if err != nil {
		return fmt.Errorf("workflow store: set assignees: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return ErrConflict
	}
	return nil
}

func openStateStrings() []string {
	var out []string
	for _, s := range requests.OpenStates() {
		out = append(out, string(s))
	}
	return out
}

// LiveChild reports whether the Request already has a resubmission that is not withdrawn or cancelled, and its id.
func LiveChild(ctx context.Context, tx dbstore.Tx, tenant, previous string) (id string, found bool, err error) {
	const q = `SELECT id::text FROM public.workflow_requests
  WHERE tenant_id = $1::uuid AND previous_request_id = $2::uuid AND state NOT IN ('withdrawn', 'cancelled')`
	if err := tx.QueryRow(ctx, q, tenant, previous).Scan(&id); err != nil {
		if dbstore.IsNoRows(err) {
			return "", false, nil
		}
		return "", false, fmt.Errorf("workflow store: read live resubmission: %w", err)
	}
	return id, true, nil
}

// IDOfOperation is the id of the Request that wraps an operation, or found false.
func IDOfOperation(ctx context.Context, tx dbstore.Tx, tenant, operation string) (id string, found bool, err error) {
	r, found, err := ForOperation(ctx, tx, tenant, operation)
	return r.ID, found, err
}
