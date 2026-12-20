package store

import (
	"context"
	"fmt"
	"time"

	"github.com/skenzeriq/activediq/internal/modules/workflow/requests"
	dbstore "github.com/skenzeriq/activediq/internal/platform/store"
)

// Decision is one stored decision (DM-66).
type Decision struct {
	ID        string
	RequestID string
	Stage     int
	Decider   string
	Decision  requests.Decision
	PlanHash  string
	Comment   string
	DecidedAt time.Time
}

// NewDecision is a decision the viewer records on their own behalf. The decider is always the viewer.
type NewDecision struct {
	ID        string
	RequestID string
	Decision  requests.Decision
	PlanHash  string // the hash of the plan the decider read; a stale or empty one is ErrPlanChanged
	Reason    string // the reject reason, or an optional comment
	// KernelRejected says the caller has seen the kernel reject the Operation on this plan, so the
	// rejection is still recorded when the completion consumer has already moved the Request to rejected.
	KernelRejected bool
}

// Recorded is the outcome of Decide: the Request as locked and the decisions of its current stage and
// plan hash, in order, so the caller can apply quorum without a second read.
type Recorded struct {
	Request Request
	Stage   []Decision
}

// samePlan refuses a decision that was not taken on the stored plan (FR-04): the hash the decider read
// must be present and equal. It is never filled in from the stored row.
func samePlan(seen, stored string) error {
	if seen == "" || seen != stored {
		return ErrPlanChanged
	}
	return nil
}

// Decide records the viewer's decision. In one step it takes the switch row FOR SHARE, locks the
// Request FOR UPDATE (concurrent decisions on one Request serialise here), and checks that the viewer
// is a party (else ErrNotFound), that the Request awaits a decision (ErrNotOpen), that the viewer is a
// current assignee (ErrNotAssignee), is not the requester (ErrSelfDecision) and has not decided this
// stage, plan hash and plan revision, nor approved or passed another stage (ErrAlreadyDecided), and read the stored plan (ErrPlanChanged), then appends the
// decision bound to that hash. Every later decision, run or reassign transaction takes the same order:
// the switch row first (shareSwitch), then Request rows, including before SetAssignees and MoveTo.
// Whether the viewer may decide at all (workflow.admin never confers it) and quorum are the caller's.
func Decide(ctx context.Context, tx dbstore.Tx, v requests.Viewer, n NewDecision) (Recorded, error) {
	if err := checkViewer(v); err != nil {
		return Recorded{}, err
	}
	switch n.Decision {
	case requests.DecisionApprove, requests.DecisionReject, requests.DecisionPass:
	default:
		return Recorded{}, fmt.Errorf("workflow store: decide: unknown decision %q", n.Decision)
	}
	comment, err := requests.NormaliseReason(n.Decision, n.Reason)
	if err != nil {
		return Recorded{}, err
	}
	// Lock order (plan decision 10): the switch row first, then the Request. A switch-off takes them in
	// that order too, so a decision and a drain cannot deadlock.
	on, err := shareSwitch(ctx, tx, v.Tenant)
	if err != nil {
		return Recorded{}, err
	}
	if !on {
		return Recorded{}, ErrDisabled
	}
	const lock = `SELECT ` + requestCols + ` FROM public.workflow_requests r WHERE ` + partyR + ` AND r.id = $4::uuid FOR UPDATE OF r`
	req, err := notFound(scanRequest(tx.QueryRow(ctx, lock, v.Tenant, v.Principal, v.Admin, n.RequestID)))
	if err != nil {
		return Recorded{}, err
	}
	if err := samePlan(n.PlanHash, req.PlanHash); err != nil {
		return Recorded{}, err
	}
	if !req.State.Awaiting() {
		late, err := unrecordedRejection(ctx, tx, v.Tenant, req, n)
		if err != nil {
			return Recorded{}, err
		}
		if !late {
			return Recorded{}, ErrNotOpen
		}
	}
	if req.RequesterID == v.Principal {
		return Recorded{}, ErrSelfDecision
	}
	if !contains(req.CurrentAssignees, v.Principal) {
		return Recorded{}, ErrNotAssignee
	}
	other, err := DecidedOtherStage(ctx, tx, v.Tenant, req.ID, v.Principal)
	if err != nil {
		return Recorded{}, err
	}
	if other {
		return Recorded{}, ErrAlreadyDecided
	}
	const ins = `INSERT INTO public.workflow_approval_decisions
  (tenant_id, id, request_id, stage, decider, decision, plan_hash, plan_revision)
  VALUES ($1::uuid, $2::uuid, $3::uuid, $4, $5, $6, NULLIF($7, ''),
    (SELECT plan_revision FROM public.workflow_requests WHERE tenant_id = $1::uuid AND id = $3::uuid))
  ON CONFLICT DO NOTHING`
	tag, err := tx.Exec(ctx, ins, v.Tenant, n.ID, req.ID, req.Stage, v.Principal, string(n.Decision), n.PlanHash)
	if err != nil {
		return Recorded{}, fmt.Errorf("workflow store: record decision: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return Recorded{}, ErrAlreadyDecided
	}
	if comment != "" {
		const insComment = `INSERT INTO public.workflow_decision_comments (tenant_id, decision_id, comment)
  VALUES ($1::uuid, $2::uuid, $3)`
		if _, err := tx.Exec(ctx, insComment, v.Tenant, n.ID, comment); err != nil {
			return Recorded{}, fmt.Errorf("workflow store: record comment: %w", err)
		}
	}
	stage, err := stageDecisions(ctx, tx, v.Tenant, req.ID, req.Stage, n.PlanHash)
	if err != nil {
		return Recorded{}, err
	}
	return Recorded{Request: req, Stage: stage}, nil
}

// unrecordedRejection reports whether n is the record of a rejection the kernel made and the Request
// already shows: rejected, not by a drain or expiry (those set an end reason), with no rejection on record.
func unrecordedRejection(ctx context.Context, tx dbstore.Tx, tenant string, r Request, n NewDecision) (bool, error) {
	if !n.KernelRejected || n.Decision != requests.DecisionReject || r.State != requests.StateRejected || r.EndReason != "" {
		return false, nil
	}
	ds, err := stageDecisions(ctx, tx, tenant, r.ID, r.Stage, n.PlanHash)
	if err != nil {
		return false, err
	}
	for _, d := range ds {
		if d.Decision == requests.DecisionReject {
			return false, nil
		}
	}
	return true, nil
}

func contains(s []string, x string) bool {
	for _, e := range s {
		if e == x {
			return true
		}
	}
	return false
}

func scanDecision(s scanner) (Decision, error) {
	var d Decision
	var dec string
	if err := s.Scan(&d.ID, &d.RequestID, &d.Stage, &d.Decider, &dec, &d.PlanHash, &d.Comment, &d.DecidedAt); err != nil {
		return Decision{}, err
	}
	d.Decision = requests.Decision(dec)
	return d, nil
}

// stageDecisions reads inside the transaction that just locked the Request, so the party check was
// done by the caller.
func stageDecisions(ctx context.Context, tx dbstore.Tx, tenant, request string, stage int, planHash string) ([]Decision, error) {
	rows, err := tx.Query(ctx, stageDecisionsQ, tenant, request, stage, planHash)
	return collectDecisions(rows, err)
}

// StageDecisions returns the decisions of one stage and plan hash at the current plan revision. It takes
// no viewer: the caller has already read the Request as a party.
func StageDecisions(ctx context.Context, tx dbstore.Tx, tenant, request string, stage int, planHash string) ([]Decision, error) {
	return stageDecisions(ctx, tx, tenant, request, stage, planHash)
}

// DecidedOtherStage reports whether decider approved or passed a stage other than the Request's current
// one at its current plan revision: one person does not hold two levels (FR-05). It takes no viewer and
// returns no row.
func DecidedOtherStage(ctx context.Context, tx dbstore.Tx, tenant, request, decider string) (bool, error) {
	const q = `SELECT EXISTS (SELECT 1 FROM public.workflow_approval_decisions d
  JOIN public.workflow_requests r ON r.tenant_id = d.tenant_id AND r.id = d.request_id AND r.plan_revision = d.plan_revision
  WHERE d.tenant_id = $1::uuid AND d.request_id = $2::uuid AND d.decider = $3 AND d.stage <> r.stage
    AND d.decision IN ('approve', 'pass'))`
	var yes bool
	if err := tx.QueryRow(ctx, q, tenant, request, decider).Scan(&yes); err != nil {
		return false, fmt.Errorf("workflow store: read decisions of other stages: %w", err)
	}
	return yes, nil
}

// maxDecisions bounds one Request's timeline read: far above any stage, quorum and reassignment count.
const maxDecisions = 10000

// Decisions returns every decision of a Request the viewer is a party to, oldest first (the timeline).
// A Request the viewer is not a party to answers ErrNotFound, never an empty list.
func Decisions(ctx context.Context, tx dbstore.Tx, v requests.Viewer, requestID string) ([]Decision, error) {
	if err := checkViewer(v); err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, decisionsByRequestQ, v.Tenant, v.Principal, v.Admin, requestID, maxDecisions)
	ds, err := collectDecisions(rows, err)
	if err != nil {
		return nil, err
	}
	if len(ds) == 0 {
		// Distinguish "no decisions yet" from "not yours": the party read of the Request decides.
		if _, err := Get(ctx, tx, v, requestID); err != nil {
			return nil, err
		}
	}
	return ds, nil
}

// ApproveDeciders returns everyone who recorded an approve decision, at any stage, on the plan and current
// plan revision of the Request that wraps the operation. It takes no viewer: it serves the execution-time check that each
// approval still counts, and returns account ids only.
func ApproveDeciders(ctx context.Context, tx dbstore.Tx, tenant, request, operation, planHash string) ([]string, error) {
	const q = `SELECT DISTINCT d.decider FROM public.workflow_approval_decisions d
  JOIN public.workflow_requests r ON r.tenant_id = d.tenant_id AND r.id = d.request_id
  WHERE d.tenant_id = $1::uuid AND d.request_id = $2::uuid AND r.operation_id = $3::uuid
    AND d.plan_hash = $4 AND d.plan_revision = r.plan_revision AND d.decision = 'approve'`
	rows, err := tx.Query(ctx, q, tenant, request, operation, planHash)
	if err != nil {
		return nil, fmt.Errorf("workflow store: read approvers: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var decider string
		if err := rows.Scan(&decider); err != nil {
			return nil, fmt.Errorf("workflow store: scan approver: %w", err)
		}
		out = append(out, decider)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("workflow store: read approvers: %w", err)
	}
	return out, nil
}

// rowSet is the part of a result set the store reads; this package may not name pgx (tenancy T5).
type rowSet interface {
	Next() bool
	Scan(dest ...any) error
	Err() error
	Close()
}

func collectDecisions(rows rowSet, qerr error) ([]Decision, error) {
	if qerr != nil {
		return nil, fmt.Errorf("workflow store: read decisions: %w", qerr)
	}
	defer rows.Close()
	var out []Decision
	for rows.Next() {
		d, err := scanDecision(rows)
		if err != nil {
			return nil, fmt.Errorf("workflow store: scan decision: %w", err)
		}
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("workflow store: read decisions: %w", err)
	}
	return out, nil
}

// EraseComments deletes the free-text comments of one decider's decisions (X11, erasure of personal
// data). The comments live beside the decisions, which are append-only and stay as recorded.
func EraseComments(ctx context.Context, tx dbstore.Tx, tenant, decider string) (int64, error) {
	const q = `DELETE FROM public.workflow_decision_comments c USING public.workflow_approval_decisions d
  WHERE c.tenant_id = $1::uuid AND d.tenant_id = c.tenant_id AND d.id = c.decision_id AND d.decider = $2`
	tag, err := tx.Exec(ctx, q, tenant, decider)
	if err != nil {
		return 0, fmt.Errorf("workflow store: erase comments: %w", err)
	}
	return tag.RowsAffected(), nil
}
