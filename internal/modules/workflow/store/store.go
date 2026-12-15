// Package store is the PostgreSQL store of the approval-workflow Request (DM-65), its append-only
// decisions (DM-66) and the tenant's switch (workflow_settings). Migration 0201 creates the tables.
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
	_ = tablekind.Declare(tablekind.Table{Name: "public.workflow_approval_decisions", Entity: "DM-66", Kind: tablekind.Tenant})
	_ = tablekind.Declare(tablekind.Table{Name: "public.workflow_settings", Entity: "DM-65", Kind: tablekind.Tenant})
)

// Typed errors for the handler to map. ErrNotFound covers a missing id and a non-party alike.
var (
	ErrNotFound       = errors.New("workflow store: request not found")
	ErrDisabled       = errors.New("workflow store: approval workflows are off")
	ErrConflict       = errors.New("workflow store: the request changed; reload and retry")
	ErrNotOpen        = errors.New("workflow store: the request is not awaiting a decision")
	ErrNotAssignee    = errors.New("workflow store: the caller is not a current assignee")
	ErrSelfDecision   = errors.New("workflow store: the requester cannot decide their own request")
	ErrAlreadyDecided = errors.New("workflow store: this decider already decided this stage")
	ErrBadCursor      = errors.New("workflow store: bad cursor")
)

// Request is a stored Request (DM-65).
type Request struct {
	ID                string
	OperationID       string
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
}

// Snapshot is the part of the Request the pure rules read.
func (r Request) Snapshot() requests.Snapshot {
	return requests.Snapshot{State: r.State, Outcome: r.Outcome}
}

// NewRequest is what a gate hold writes (K2 OnHeld).
type NewRequest struct {
	ID                string
	OperationID       string
	RequesterID       string
	DefinitionID      string
	DefinitionVersion int
	Stage             int
	Priority          string // empty means normal
	PlanHash          string
	DueAt             *time.Time
	CurrentAssignees  []string
	AssigneeReasons   []byte // JSON object; nil means {}
}

// requestCols is the column list every read selects, in scan order.
const requestCols = `r.id, r.operation_id, r.requester_id, r.definition_id, r.definition_version, r.state,
  coalesce(r.outcome, ''), coalesce(r.end_reason, ''), r.stage, r.priority, coalesce(r.plan_hash, ''), r.due_at,
  r.current_assignees, r.former_assignees, r.assignee_reasons::text, r.version, r.created_at, r.updated_at, r.ended_at`

// The party predicate (FR-25) with fixed placeholders: $1 tenant, $2 principal, $3 holds workflow.admin.
// It is requests.PartyPredicate over requests.DefaultColumns, qualified with the table alias r.
const partyR = `r.tenant_id = $1::uuid AND ($3::boolean OR r.requester_id = $2 OR $2 = ANY(r.current_assignees) OR $2 = ANY(r.former_assignees))`

const decisionCols = `d.id, d.request_id, d.stage, d.decider, d.decision, coalesce(d.plan_hash, ''), coalesce(d.comment, ''), d.decided_at`

// decisionsByRequestQ reads one Request's decisions through the party predicate: $1 tenant, $2 principal,
// $3 admin, $4 request id, $5 limit.
const decisionsByRequestQ = `SELECT ` + decisionCols + ` FROM public.workflow_approval_decisions d
  JOIN public.workflow_requests r ON r.tenant_id = d.tenant_id AND r.id = d.request_id
  WHERE d.request_id = $4::uuid AND ` + partyR + `
  ORDER BY d.decided_at, d.id LIMIT $5`

// stageDecisionsQ reads the decisions of one stage and plan hash of a Request the caller has locked.
const stageDecisionsQ = `SELECT ` + decisionCols + ` FROM public.workflow_approval_decisions d
  WHERE d.tenant_id = $1::uuid AND d.request_id = $2::uuid AND d.stage = $3 AND coalesce(d.plan_hash, '') = $4
  ORDER BY d.decided_at, d.id LIMIT 10000`

type scanner interface{ Scan(dest ...any) error }

func scanRequest(s scanner) (Request, error) {
	var r Request
	var state, outcome string
	var reasons string
	if err := s.Scan(&r.ID, &r.OperationID, &r.RequesterID, &r.DefinitionID, &r.DefinitionVersion, &state,
		&outcome, &r.EndReason, &r.Stage, &r.Priority, &r.PlanHash, &r.DueAt,
		&r.CurrentAssignees, &r.FormerAssignees, &reasons, &r.Version, &r.CreatedAt, &r.UpdatedAt, &r.EndedAt); err != nil {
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

// Cursor is the keyset position of a list: the last row of the previous page.
type Cursor struct {
	CreatedAt time.Time
	ID        string
}

// Page is one page of a box, newest first.
type Page struct {
	Items []Request
	Next  *Cursor // nil on the last page
}

// MaxPageSize bounds a list page.
const MaxPageSize = 200

// List returns one page of a box the viewer may see (newest first, keyset). The box predicate is part
// of the SQL: to-approve is the viewer as current assignee of a Request awaiting a decision, mine the
// requester's own, all needs workflow.admin (requests.ErrForbidden otherwise).
func List(ctx context.Context, tx dbstore.Tx, v requests.Viewer, box requests.Box, after *Cursor, limit int) (Page, error) {
	if err := checkViewer(v); err != nil {
		return Page{}, err
	}
	if limit <= 0 || limit > MaxPageSize {
		limit = 50
	}
	var useCursor bool
	var curAt time.Time
	var curID string
	if after != nil {
		if after.ID == "" || after.CreatedAt.IsZero() {
			return Page{}, ErrBadCursor
		}
		useCursor, curAt, curID = true, after.CreatedAt, after.ID
	}
	const q = `SELECT ` + requestCols + ` FROM public.workflow_requests r
  WHERE ` + partyR + `
    AND (($4::text = 'all')
      OR ($4::text = 'mine' AND r.requester_id = $2)
      OR ($4::text = 'to-approve' AND $2 = ANY(r.current_assignees) AND r.state = ANY($5::text[])))
    AND (NOT $6::boolean OR (r.created_at, r.id) < ($7::timestamptz, $8::uuid))
  ORDER BY r.created_at DESC, r.id DESC LIMIT $9`
	if err := boxAllowed(v, box); err != nil {
		return Page{}, err
	}
	// curID is only read when useCursor is set; an all-zero uuid keeps the placeholder typed.
	if !useCursor {
		curAt, curID = time.Unix(0, 0).UTC(), "00000000-0000-0000-0000-000000000000"
	}
	rows, err := tx.Query(ctx, q, v.Tenant, v.Principal, v.Admin, string(box), awaitingStates(), useCursor, curAt, curID, limit+1)
	if err != nil {
		return Page{}, fmt.Errorf("workflow store: list requests: %w", err)
	}
	defer rows.Close()
	var items []Request
	for rows.Next() {
		r, err := scanRequest(rows)
		if err != nil {
			return Page{}, fmt.Errorf("workflow store: scan request: %w", err)
		}
		items = append(items, r)
	}
	if err := rows.Err(); err != nil {
		return Page{}, fmt.Errorf("workflow store: list requests: %w", err)
	}
	p := Page{Items: items}
	if len(items) > limit {
		p.Items = items[:limit]
		last := p.Items[limit-1]
		p.Next = &Cursor{CreatedAt: last.CreatedAt, ID: last.ID}
	}
	return p, nil
}

// boxAllowed applies the same refusals as requests.BoxPredicate, which also yields ErrBadBox.
func boxAllowed(v requests.Viewer, box requests.Box) error {
	_, err := requests.BoxPredicate(v, box, requests.DefaultColumns, 1)
	return err
}

func awaitingStates() []string {
	return []string{string(requests.StateInReview), string(requests.StateInApproval), string(requests.StateAwaitingRun)}
}

// Counts returns the per-box counts the viewer may see; the all count is absent for a non-admin.
func Counts(ctx context.Context, tx dbstore.Tx, v requests.Viewer) (requests.BoxCounts, error) {
	if err := checkViewer(v); err != nil {
		return nil, err
	}
	const q = `SELECT
    count(*) FILTER (WHERE $2 = ANY(r.current_assignees) AND r.state = ANY($4::text[])),
    count(*) FILTER (WHERE r.requester_id = $2),
    count(*)
  FROM public.workflow_requests r WHERE ` + partyR
	var toApprove, mine, all int
	if err := tx.QueryRow(ctx, q, v.Tenant, v.Principal, v.Admin, awaitingStates()).Scan(&toApprove, &mine, &all); err != nil {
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
	if tenant == "" || n.ID == "" || n.OperationID == "" || n.RequesterID == "" || n.DefinitionID == "" || n.DefinitionVersion < 1 {
		return "", false, fmt.Errorf("workflow store: create request: missing field")
	}
	on, err := shareSwitch(ctx, tx, tenant)
	if err != nil {
		return "", false, err
	}
	if !on {
		return "", false, ErrDisabled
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
   due_at, current_assignees, assignee_reasons)
  VALUES ($1::uuid, $2::uuid, $3::uuid, $4, $5, $6, 'submitted', $7, $8, NULLIF($9, ''), $10, $11::text[], $12::jsonb)
  ON CONFLICT (tenant_id, operation_id) DO NOTHING`
	tag, err := tx.Exec(ctx, ins, tenant, n.ID, n.OperationID, n.RequesterID, n.DefinitionID, n.DefinitionVersion, n.Stage, prio,
		n.PlanHash, n.DueAt, assignees, string(reasons))
	if err != nil {
		return "", false, fmt.Errorf("workflow store: create request: %w", err)
	}
	if tag.RowsAffected() == 1 {
		return n.ID, true, nil
	}
	const existing = `SELECT id::text FROM public.workflow_requests WHERE tenant_id = $1::uuid AND operation_id = $2::uuid`
	if err := tx.QueryRow(ctx, existing, tenant, n.OperationID).Scan(&id); err != nil {
		return "", false, fmt.Errorf("workflow store: create request: read existing: %w", err)
	}
	return id, false, nil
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
// allowed. System paths (the gate callbacks, ExpireRequest) call it with the tenant; it returns no row.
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
// becomes a former assignee, who stays a party for reading (FR-25). The Request is locked FOR UPDATE.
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
