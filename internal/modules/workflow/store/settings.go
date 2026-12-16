package store

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/skenzeriq/activediq/internal/modules/workflow/requests"
	"github.com/skenzeriq/activediq/internal/modules/workflow/settings"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	dbstore "github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// shareSwitch reads the tenant's switch with its row locked FOR SHARE: new Requests and decisions hold
// the lock while they write, so a switch-off (FOR UPDATE) waits for them and they see it off afterwards
// (decision 10, the submit race). No row means off.
func shareSwitch(ctx context.Context, tx dbstore.Tx, tenantID string) (bool, error) {
	const q = `SELECT workflow_enabled FROM public.workflow_settings WHERE tenant_id = $1::uuid FOR SHARE`
	var on bool
	if err := tx.QueryRow(ctx, q, tenantID).Scan(&on); err != nil {
		if dbstore.IsNoRows(err) {
			return false, nil
		}
		return false, fmt.Errorf("workflow store: read switch: %w", err)
	}
	return on, nil
}

// Settings is the switch and its last change, as the banner and getWorkflowSettings read them.
type Settings struct {
	Enabled      bool
	ChangedBy    string
	ChangedAt    *time.Time
	ChangedTo    *bool
	DrainedCount int
}

// ReadSettings returns the switch and the last change to a workflow.admin viewer; anyone else gets
// requests.ErrForbidden (the handler also allows tenant-owners through Admin).
func ReadSettings(ctx context.Context, tx dbstore.Tx, v requests.Viewer) (Settings, error) {
	if err := checkViewer(v); err != nil {
		return Settings{}, err
	}
	if !v.Admin {
		return Settings{}, requests.ErrForbidden
	}
	const q = `SELECT workflow_enabled, coalesce(changed_by, ''), changed_at, changed_to, drained_count
  FROM public.workflow_settings WHERE tenant_id = $1::uuid`
	var s Settings
	if err := tx.QueryRow(ctx, q, v.Tenant).Scan(&s.Enabled, &s.ChangedBy, &s.ChangedAt, &s.ChangedTo, &s.DrainedCount); err != nil {
		if dbstore.IsNoRows(err) {
			return Settings{}, nil
		}
		return Settings{}, fmt.Errorf("workflow store: read settings: %w", err)
	}
	return s, nil
}

// ExpireFunc ends one open Request inside the caller's transaction: the kernel's ExpireRequest (K5),
// supplied when the module is wired. It also records the Request's end state; the drain here writes none.
type ExpireFunc func(ctx context.Context, tx dbstore.Tx, requestID, reason string) error

// AuditFunc appends the settings audit event in the same transaction (the module wires it to the
// audit sink).
type AuditFunc func(ctx context.Context, tx dbstore.Tx, e settings.Event) error

// SettingsStore implements settings.Store over the database.
type SettingsStore struct {
	DB     *dbstore.DB
	Expire ExpireFunc
	Audit  AuditFunc
}

var _ settings.Store = SettingsStore{}

var errRolledBack = errors.New("workflow settings: rolled back")

// Begin opens the one transaction of a change. The database layer runs a transaction as a callback, so
// the callback runs on its own goroutine and parks until Commit or Rollback; the caller's deferred
// Rollback (settings.SetWorkflowEnabled) guarantees it never leaks.
func (s SettingsStore) Begin(ctx context.Context, tid tenant.ID) (settings.Tx, error) {
	if s.DB == nil || s.Expire == nil || s.Audit == nil {
		return nil, errors.New("workflow settings: store is not wired")
	}
	b := &bridge{s: s, tenant: tid.String(), ready: make(chan dbstore.Tx), finish: make(chan error), result: make(chan error, 1)}
	go func() {
		b.result <- s.DB.WithTenant(ctx, tid, func(_ context.Context, tx dbstore.Tx) error {
			b.ready <- tx
			return <-b.finish
		})
	}()
	select {
	case b.tx = <-b.ready:
		return b, nil
	case err := <-b.result:
		if err == nil {
			err = errors.New("transaction ended before it began")
		}
		return nil, fmt.Errorf("workflow settings: begin: %w", err)
	}
}

type bridge struct {
	s      SettingsStore
	tenant string
	tx     dbstore.Tx
	ready  chan dbstore.Tx
	finish chan error
	result chan error
	done   bool
}

// LockSettings makes sure the tenant's row exists (an off row is the same as no row) and reads the
// switch with the row locked FOR UPDATE.
func (b *bridge) LockSettings(ctx context.Context) (bool, error) {
	const ensure = `INSERT INTO public.workflow_settings (tenant_id) VALUES ($1::uuid) ON CONFLICT (tenant_id) DO NOTHING`
	if _, err := b.tx.Exec(ctx, ensure, b.tenant); err != nil {
		return false, err
	}
	const lock = `SELECT workflow_enabled FROM public.workflow_settings WHERE tenant_id = $1::uuid FOR UPDATE`
	var on bool
	if err := b.tx.QueryRow(ctx, lock, b.tenant).Scan(&on); err != nil {
		return false, err
	}
	return on, nil
}

// ExpireOpenRequests locks the open Requests that are not executing ORDER BY id FOR UPDATE and ends
// each through the kernel's ExpireRequest with the reason. The kernel alone knows whether an approved
// one is still awaiting approval or already queued: it answers operation.ErrExpireNotAwait for the
// latter, and that Request is left alone (plan decision 10). The count is of Requests actually expired.
func (b *bridge) ExpireOpenRequests(ctx context.Context, reason string) (int, error) {
	const q = `SELECT id::text FROM public.workflow_requests WHERE tenant_id = $1::uuid AND state = ANY($2::text[]) ORDER BY id FOR UPDATE`
	rows, err := b.tx.Query(ctx, q, b.tenant, drainStates())
	if err != nil {
		return 0, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	return expireEach(ids, func(id string) error { return b.s.Expire(ctx, b.tx, id, reason) })
}

// drainStates is the open states a switch-off may end: executing work is left to finish.
func drainStates() []string {
	return slices.DeleteFunc(openStateStrings(), func(s string) bool { return s == string(requests.StateExecuting) })
}

func expireEach(ids []string, expire func(id string) error) (int, error) {
	n := 0
	for _, id := range ids {
		switch err := expire(id); {
		case errors.Is(err, operation.ErrExpireNotAwait):
		case err != nil:
			return 0, fmt.Errorf("expire request %s: %w", id, err)
		default:
			n++
		}
	}
	return n, nil
}

// WriteEnabled stores the value and the last-change columns the banner reads.
func (b *bridge) WriteEnabled(ctx context.Context, enabled bool, by settings.Actor, drained int) error {
	const q = `UPDATE public.workflow_settings SET workflow_enabled = $2, changed_by = $3, changed_session = $4,
  changed_at = now(), changed_to = $2, drained_count = $5, updated_at = now() WHERE tenant_id = $1::uuid`
	tag, err := b.tx.Exec(ctx, q, b.tenant, enabled, by.Principal, by.Session, drained)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errors.New("settings row missing")
	}
	return nil
}

// Audit appends the event through the wired sink in this transaction.
func (b *bridge) Audit(ctx context.Context, e settings.Event) error { return b.s.Audit(ctx, b.tx, e) }

// Commit commits and waits for the database's answer, including the commit hook.
func (b *bridge) Commit(context.Context) error { return b.end(nil) }

// Rollback abandons the transaction; after Commit or an earlier Rollback it does nothing.
func (b *bridge) Rollback(context.Context) error {
	err := b.end(errRolledBack)
	if errors.Is(err, errRolledBack) {
		return nil
	}
	return err
}

func (b *bridge) end(with error) error {
	if b.done {
		return nil
	}
	b.done = true
	b.finish <- with
	return <-b.result
}

// Enabled reads the tenant's switch without a lock, for the reads that answer only while it is on. No row
// means off.
func Enabled(ctx context.Context, tx dbstore.Tx, tenantID string) (bool, error) {
	const q = `SELECT workflow_enabled FROM public.workflow_settings WHERE tenant_id = $1::uuid`
	var on bool
	if err := tx.QueryRow(ctx, q, tenantID).Scan(&on); err != nil {
		if dbstore.IsNoRows(err) {
			return false, nil
		}
		return false, fmt.Errorf("workflow store: read switch: %w", err)
	}
	return on, nil
}

// ShareEnabled is Enabled with the settings row locked FOR SHARE, for a write that a switch-off must
// wait for (decision 10).
func ShareEnabled(ctx context.Context, tx dbstore.Tx, tenantID string) (bool, error) {
	return shareSwitch(ctx, tx, tenantID)
}
