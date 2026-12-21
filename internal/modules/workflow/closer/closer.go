// Package closer is the Request completion consumer (ADR-0005 amendment M2d-F1, K7): the one writer of
// the Request states that follow an Operation ending without a gate callback. It reads the committed
// audit chain as a wake-up, takes the state from the kernel, and records it. It records, never decides:
// it calls no approval, rejection, expiry or routing entry point.
package closer

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math"
	"regexp"
	"time"

	"github.com/skenzeriq/activediq/internal/modules/workflow/alerts"
	"github.com/skenzeriq/activediq/internal/modules/workflow/definitions"
	"github.com/skenzeriq/activediq/internal/modules/workflow/defstore"
	"github.com/skenzeriq/activediq/internal/modules/workflow/requests"
	wfstore "github.com/skenzeriq/activediq/internal/modules/workflow/store"
	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/audit/chain"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tablekind"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

var (
	_ = tablekind.Declare(tablekind.Table{Name: "public.workflow_request_close_cursors", Entity: "DM-65", Kind: tablekind.Tenant})
	_ = tablekind.Declare(tablekind.Table{Name: "public.workflow_request_outcomes", Entity: "DM-65", Kind: tablekind.Tenant})
)

// Audit kinds (FR-26).
const (
	KindExecuting audit.Kind = "workflow.request.executing"
	KindClosed    audit.Kind = "workflow.request.closed"
	KindStalled   audit.Kind = "workflow.request_close.stalled"
)

const (
	budget     = 1500 * time.Millisecond
	sweepChunk = 100
	stallAfter = 5
	codeFailed = "close_failed"
)

// storedDefinition matches the id of a definition in the store; other ids are built in.
var storedDefinition = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

var by = authority.Chain{Requester: authority.Principal{ID: "workflow-request-close", Kind: authority.System}}

// EventReader is the read port of the audit chain (audit.Reader).
type EventReader interface {
	ReadAfter(ctx context.Context, tx store.Tx, t tenant.ID, seq uint64, limit int) ([]chain.Envelope, uint64, error)
}

// StatusReader reads an Operation's persisted state (operation.Runner).
type StatusReader interface {
	StatusOf(ctx context.Context, t tenant.ID, opID string) (operation.Status, error)
}

// Consumer closes Requests whose Operation moved.
type Consumer struct {
	DB     *store.DB
	Events EventReader
	Status StatusReader
	Alerts alerts.Closer
	Audit  audit.Sink
}

type candidate struct {
	request, operation string
	status             operation.Status
}

type cursor struct {
	last, sweepHead *int64
	after           string
}

// Run reads tenant t's chain until it is caught up or the time budget is spent. A failed batch leaves
// the cursor where it was, is counted, and after five failures at one position is audited once.
func (c *Consumer) Run(ctx context.Context, t tenant.ID) error {
	start := time.Now()
	for {
		more, at, err := c.batch(ctx, t)
		if err != nil {
			return errors.Join(err, c.failed(ctx, t, at))
		}
		if !more || time.Since(start) >= budget || ctx.Err() != nil {
			return nil
		}
	}
}

// batch does one step. at is the cursor position it worked from, for the failure count.
func (c *Consumer) batch(ctx context.Context, t tenant.ID) (more bool, at int64, err error) {
	var cur cursor
	err = c.DB.WithTenant(ctx, t, func(ctx context.Context, tx store.Tx) error {
		cur, err = readCursor(ctx, tx, t, false)
		return err
	})
	if err != nil {
		return false, 0, err
	}
	if cur.last == nil {
		more, err = c.sweep(ctx, t, cur)
		return more, 0, err
	}
	at = *cur.last
	var cands []candidate
	var next int64
	var head uint64
	err = c.DB.WithTenant(ctx, t, func(ctx context.Context, tx store.Tx) error {
		envs, h, err := c.Events.ReadAfter(ctx, tx, t, uint64(at), audit.MaxReadBatch)
		if err != nil {
			return err
		}
		head, next = h, at
		var ops []string
		for _, e := range envs {
			next = int64(e.Seq)
			switch audit.Kind(e.Kind) {
			case operation.KindOperationStarted, operation.KindOperationCompleted, operation.KindOperationCancelled,
				operation.KindOperationRejected:
				if e.Operation != "" {
					ops = append(ops, e.Operation)
				}
			}
		}
		if len(ops) == 0 {
			return nil
		}
		cands, err = collect(tx.Query(ctx, `SELECT id::text, operation_id::text FROM public.workflow_requests
  WHERE tenant_id = $1::uuid AND state = ANY($2::text[]) AND operation_id = ANY($3::uuid[]) ORDER BY id`, t.String(), openStates(), ops))
		return err
	})
	if errors.Is(err, audit.ErrNoHead) {
		return false, at, nil
	}
	if err != nil || next == at {
		return false, at, err
	}
	if err := c.statuses(ctx, t, cands); err != nil {
		return false, at, err
	}
	moved := false
	err = c.DB.WithTenant(ctx, t, func(ctx context.Context, tx store.Tx) error {
		locked, err := readCursor(ctx, tx, t, true)
		if err != nil || locked.last == nil || *locked.last != at {
			return err // another run moved it
		}
		for _, cand := range cands {
			if err := c.apply(ctx, tx, t, cand); err != nil {
				return err
			}
		}
		moved = true
		_, err = tx.Exec(ctx, `UPDATE public.workflow_request_close_cursors SET last_seq = $2, fail_seq = NULL, fail_count = 0
  WHERE tenant_id = $1::uuid`, t.String(), next)
		return err
	})
	return err == nil && moved && uint64(next) < head, at, err
}

// sweep handles a missing cursor (first run, or lost) without reading the chain from the start: record
// the head, record the state of every open Request, then continue from that head.
func (c *Consumer) sweep(ctx context.Context, t tenant.ID, cur cursor) (bool, error) {
	var head int64
	var cands []candidate
	err := c.DB.WithTenant(ctx, t, func(ctx context.Context, tx store.Tx) (err error) {
		if cur.sweepHead != nil {
			head = *cur.sweepHead
		} else {
			_, h, err := c.Events.ReadAfter(ctx, tx, t, math.MaxInt64, 1)
			if err != nil {
				return err
			}
			head = int64(h)
		}
		cands, err = collect(tx.Query(ctx, `SELECT id::text, operation_id::text FROM public.workflow_requests
  WHERE tenant_id = $1::uuid AND state = ANY($2::text[]) AND id > coalesce(NULLIF($3, '')::uuid, '00000000-0000-0000-0000-000000000000'::uuid)
  ORDER BY id LIMIT $4`, t.String(), openStates(), cur.after, sweepChunk))
		return err
	})
	if errors.Is(err, audit.ErrNoHead) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err := c.statuses(ctx, t, cands); err != nil {
		return false, err
	}
	moved := false
	err = c.DB.WithTenant(ctx, t, func(ctx context.Context, tx store.Tx) error {
		locked, err := readCursor(ctx, tx, t, true)
		if err != nil || locked.last != nil || locked.after != cur.after {
			return err
		}
		for _, cand := range cands {
			if err := c.apply(ctx, tx, t, cand); err != nil {
				return err
			}
		}
		moved = true
		if len(cands) < sweepChunk {
			_, err = tx.Exec(ctx, `UPDATE public.workflow_request_close_cursors SET last_seq = $2, sweep_head = NULL, sweep_after = NULL,
  fail_seq = NULL, fail_count = 0 WHERE tenant_id = $1::uuid`, t.String(), head)
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE public.workflow_request_close_cursors SET sweep_head = $2, sweep_after = $3::uuid,
  fail_seq = NULL, fail_count = 0 WHERE tenant_id = $1::uuid`, t.String(), head, cands[len(cands)-1].request)
		return err
	})
	return err == nil && moved, err
}

func (c *Consumer) statuses(ctx context.Context, t tenant.ID, cands []candidate) error {
	for i := range cands {
		s, err := c.Status.StatusOf(ctx, t, cands[i].operation)
		if err != nil {
			return fmt.Errorf("workflow close: operation status: %w", err)
		}
		cands[i].status = s
	}
	return nil
}

// apply records one Request's Operation state in the batch transaction.
func (c *Consumer) apply(ctx context.Context, tx store.Tx, t tenant.ID, cand candidate) error {
	phase, ev, res := "terminal", requests.OpCompleted, requests.OperationResult{}
	switch cand.status.State {
	case operation.OpRunning, operation.OpCancelling:
		phase, ev = "started", requests.OpStarted
	case operation.OpSucceeded, operation.OpNoChange:
	case operation.OpPartiallySucceeded:
		res = requests.OperationResult{Succeeded: 1, Failed: 1} // partial even when only blocked items failed it
	case operation.OpFailed:
		res = requests.OperationResult{Failed: 1}
	case operation.OpPlanFailed:
		res = requests.OperationResult{Result: requests.ResultPlanFailed}
	case operation.OpCancelled:
		ev = requests.OpCancelled
	case operation.OpRejected:
		ev = requests.OpRejected
	default:
		return nil
	}
	var state, definition string
	var version, defVersion, stage int
	err := tx.QueryRow(ctx, `SELECT state, version, stage, definition_id, definition_version FROM public.workflow_requests
  WHERE tenant_id = $1::uuid AND id = $2::uuid FOR UPDATE`, t.String(), cand.request).Scan(&state, &version, &stage, &definition, &defVersion)
	if err != nil {
		return fmt.Errorf("workflow close: lock request: %w", err)
	}
	tag, err := tx.Exec(ctx, `INSERT INTO public.workflow_request_outcomes (tenant_id, request_id, phase, operation_state)
  VALUES ($1::uuid, $2::uuid, $3, $4) ON CONFLICT DO NOTHING`, t.String(), cand.request, phase, string(cand.status.State))
	if err != nil {
		return fmt.Errorf("workflow close: record outcome: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return nil
	}
	to, outcome, ok := requests.FromOperation(requests.State(state), ev, res)
	if !ok {
		return nil
	}
	if err := wfstore.MoveTo(ctx, tx, t.String(), wfstore.Move{ID: cand.request, Version: version, To: to, Outcome: outcome, Stage: stage}); err != nil {
		return fmt.Errorf("workflow close: move request: %w", err)
	}
	kind := KindExecuting
	if phase == "terminal" {
		kind = KindClosed
		approved, err := approved(ctx, tx, t, cand.request, definition, defVersion, stage)
		if err != nil {
			return err
		}
		if approved && to == requests.StateClosed && cand.status.State == operation.OpPlanFailed {
			if _, err := tx.Exec(ctx, `UPDATE public.workflow_requests SET close_reason = 'plan_failed'
  WHERE tenant_id = $1::uuid AND id = $2::uuid`, t.String(), cand.request); err != nil {
				return fmt.Errorf("workflow close: close reason: %w", err)
			}
		}
		if err := c.Alerts.OnClosed(ctx, tx, t, alerts.Closed{RequestID: cand.request, Operation: cand.status.State,
			Approved: approved, Items: alerts.CountsOf(cand.status.Items)}); err != nil {
			return err
		}
	}
	// Details are in strictly increasing key order, as the chain requires.
	details := []chain.Detail{{Key: "operationState", Value: string(cand.status.State)}, {Key: "state", Value: string(to)}}
	if err := c.Audit.Append(ctx, tx, audit.Event{ID: "wfreq-" + cand.request + "-" + phase, At: time.Now().UTC(), Kind: kind, Actor: by,
		Target: authority.TargetRef{GUID: cand.request, Class: "workflow_request"}, Component: "workflow", Outcome: audit.Success,
		Details: details}); err != nil {
		return fmt.Errorf("workflow close: audit %s: %w", kind, err)
	}
	return nil
}

// approved reports whether an approval of the final approval stage was recorded on the plan revision the
// Request now has; an approval of an earlier plan is spent. Stages count from 1. A definition that is
// not stored (a built-in one resolved from config) has one stage, the Request's own.
func approved(ctx context.Context, tx store.Tx, t tenant.ID, request, definition string, version, stage int) (bool, error) {
	final := stage
	if storedDefinition.MatchString(definition) {
		d, err := defstore.Pinned(ctx, tx, t.String(), definition, version)
		switch {
		case errors.Is(err, defstore.ErrNotFound):
		case err != nil:
			return false, err
		default:
			for i, s := range d.Stages {
				if s.Kind == definitions.StageApproval {
					final = i + 1
				}
			}
		}
	}
	var yes bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM public.workflow_approval_decisions d
  JOIN public.workflow_requests r ON r.tenant_id = d.tenant_id AND r.id = d.request_id AND r.plan_revision = d.plan_revision
  WHERE d.tenant_id = $1::uuid AND d.request_id = $2::uuid AND d.decision = 'approve' AND d.stage >= $3)`, t.String(), request, final).Scan(&yes); err != nil {
		return false, fmt.Errorf("workflow close: read decisions: %w", err)
	}
	return yes, nil
}

// failed counts a failed batch in its own transaction. A missing cursor row is made here too.
func (c *Consumer) failed(ctx context.Context, t tenant.ID, at int64) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	return c.DB.WithTenant(ctx, t, func(ctx context.Context, tx store.Tx) error {
		var n int
		if err := tx.QueryRow(ctx, `INSERT INTO public.workflow_request_close_cursors AS k (tenant_id, fail_seq, fail_count)
  VALUES ($1::uuid, $2, 1) ON CONFLICT (tenant_id) DO UPDATE
  SET fail_count = CASE WHEN k.fail_seq = $2 THEN k.fail_count + 1 ELSE 1 END, fail_seq = $2
  RETURNING fail_count`, t.String(), at).Scan(&n); err != nil {
			return fmt.Errorf("workflow close: count failure: %w", err)
		}
		if n != stallAfter {
			return nil
		}
		return c.Audit.Append(ctx, tx, audit.Event{ID: "wfclose-stalled-" + rand.Text(), At: time.Now().UTC(), Kind: KindStalled, Actor: by,
			Component: "workflow", Outcome: audit.Failure, Reason: codeFailed, Details: []chain.Detail{{Key: "seq", Value: fmt.Sprint(at)}}})
	})
}

// readCursor reads the tenant's cursor. With lock it makes the row first: a missing row cannot be locked.
func readCursor(ctx context.Context, tx store.Tx, t tenant.ID, lock bool) (cursor, error) {
	var row store.Row
	if lock {
		if _, err := tx.Exec(ctx, `INSERT INTO public.workflow_request_close_cursors (tenant_id) VALUES ($1::uuid) ON CONFLICT DO NOTHING`, t.String()); err != nil {
			return cursor{}, fmt.Errorf("workflow close: make cursor: %w", err)
		}
		row = tx.QueryRow(ctx, `SELECT last_seq, sweep_head, coalesce(sweep_after::text, '') FROM public.workflow_request_close_cursors
  WHERE tenant_id = $1::uuid FOR UPDATE`, t.String())
	} else {
		row = tx.QueryRow(ctx, `SELECT last_seq, sweep_head, coalesce(sweep_after::text, '') FROM public.workflow_request_close_cursors
  WHERE tenant_id = $1::uuid`, t.String())
	}
	var c cursor
	if err := row.Scan(&c.last, &c.sweepHead, &c.after); err != nil && !store.IsNoRows(err) {
		return cursor{}, fmt.Errorf("workflow close: read cursor: %w", err)
	}
	return c, nil
}

func collect(rows store.Rows, err error) ([]candidate, error) {
	if err != nil {
		return nil, fmt.Errorf("workflow close: open requests: %w", err)
	}
	defer rows.Close()
	var out []candidate
	for rows.Next() {
		var c candidate
		if err := rows.Scan(&c.request, &c.operation); err != nil {
			return nil, fmt.Errorf("workflow close: open requests: %w", err)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func openStates() []string {
	var out []string
	for _, s := range requests.OpenStates() {
		out = append(out, string(s))
	}
	return out
}
