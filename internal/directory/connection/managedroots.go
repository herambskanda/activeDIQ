package connection

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// Managed roots (M2b-F11): the subtrees, by objectGUID, a connection may be written in. A root widens
// what the product may write and never grants a right: the right must still verify in the directory.
// The connector's V7e keeps its own identity outside every root.

// AuditManagedRootsChanged records a change of the set (before and after root GUIDs), and a refused one.
const AuditManagedRootsChanged audit.Kind = "connection.managed_roots_changed"

// MaxManagedRoots caps the set of one connection.
const MaxManagedRoots = 64

// Errors of SetManagedRoots. None echoes a root.
var (
	ErrRootNotFound = errors.New("connection: managed root does not exist")
	ErrRootTier0    = errors.New("connection: managed root is a tier0 object")
	// ErrRootNotContainer: rights verified on a leaf object would say nothing about an OU's objects.
	ErrRootNotContainer = errors.New("connection: managed root is not an organizational unit or container")
	ErrTooManyRoots     = errors.New("connection: too many managed roots")
	// ErrNoRootProbe: nothing can check a root, so none is accepted.
	ErrNoRootProbe = errors.New("connection: no root probe wired")
	// ErrRootsNotVerified: the new set is stored, but the verification that follows it did not run. The
	// write families stay not_checked until one does.
	ErrRootsNotVerified = errors.New("connection: managed roots stored but not verified")
)

// Reason codes of a refused change.
const (
	reasonRootNotFound = "root_not_found"
	reasonRootTier0    = "root_tier0"
	reasonRootClass    = "root_not_container"
)

// nilGUID names no object.
const nilGUID = "00000000-0000-0000-0000-000000000000"

// RootState is what the directory says about a candidate root. Tier0 is membership of the connector's
// Tier-0 set, which includes the naming-context heads. Container: the object's class is
// organizationalUnit or container.
type RootState struct{ Exists, Tier0, Container bool }

// RootProbe reads a candidate root live from the connection's directory. An error means unknown, and
// the root is not accepted. directory/client implements it.
type RootProbe interface {
	ProbeRoot(ctx context.Context, tid tenant.ID, conn Connection, guid string) (RootState, error)
}

// WithRootProbe wires the probe. Without it SetManagedRoots accepts only the empty set.
func WithRootProbe(p RootProbe) Option { return func(sv *Service) { sv.roots = p } }

// ManagedRoots is the set of a connection: sorted canonical GUIDs, and when it last changed (nil if it
// was never set). Evidence of a run started before ChangedAt does not speak for this set.
type ManagedRoots struct {
	Roots     []string
	ChangedAt *time.Time
}

// SetManagedRoots replaces the connection's managed roots. Every root is probed first; one missing,
// Tier-0 or non-container root refuses the whole set. The change and its audit event commit together, then one
// verification runs. The route that calls it checks connections.manage and step-up.
func (s *Service) SetManagedRoots(ctx context.Context, tid tenant.ID, id ID, roots []string, actor authority.Chain) (ManagedRoots, error) {
	if err := actor.Validate(); err != nil {
		return ManagedRoots{}, err
	}
	set, err := canonRoots(roots)
	if err != nil {
		return ManagedRoots{}, err
	}
	conn, err := s.reg.Get(ctx, tid, id)
	if err != nil {
		return ManagedRoots{}, err
	}
	if err := rootsSettable(conn); err != nil {
		return ManagedRoots{}, err
	}
	// The directory is read outside any database transaction.
	if len(set) > 0 && s.roots == nil {
		return ManagedRoots{}, ErrNoRootProbe
	}
	for _, g := range set {
		st, err := s.roots.ProbeRoot(ctx, tid, conn, g)
		switch {
		case err != nil:
			return ManagedRoots{}, fmt.Errorf("connection: probe managed root: %w", err)
		case !st.Exists:
			return ManagedRoots{}, s.refuseRoots(ctx, tid, conn, actor, reasonRootNotFound, ErrRootNotFound)
		case st.Tier0:
			return ManagedRoots{}, s.refuseRoots(ctx, tid, conn, actor, reasonRootTier0, ErrRootTier0)
		case !st.Container:
			return ManagedRoots{}, s.refuseRoots(ctx, tid, conn, actor, reasonRootClass, ErrRootNotContainer)
		}
	}

	var out ManagedRoots
	err = s.reg.with(ctx, tid, func(ctx context.Context, tx store.Tx) error {
		// The row lock serialises concurrent changes, so before and after in the audit event are exact.
		c, _, err := lock(ctx, tx, id)
		if err != nil {
			return err
		}
		if err := rootsSettable(c); err != nil {
			return err
		}
		conn = c
		before, err := getManagedRoots(ctx, tx, id)
		if err != nil {
			return err
		}
		at := s.now().Truncate(time.Microsecond)
		if err := replaceManagedRoots(ctx, tx, id, set, string(actor.Requester.ID), at); err != nil {
			return err
		}
		out = ManagedRoots{Roots: set, ChangedAt: &at}
		ev := s.base(AuditManagedRootsChanged, actor, c, audit.Success, "")
		ev.Changes = []audit.Change{{Attribute: "managed_roots", Before: before.Roots, After: set}}
		return s.sink.Append(ctx, tx, ev)
	})
	if err != nil {
		return ManagedRoots{}, err
	}

	var kind VerificationKind
	switch conn.State {
	case StateDraft:
		kind = KindOnboarding
	case StateActive, StateSuspended:
		kind = KindManual
	default:
		// A run is in flight; it started before this change.
		return out, fmt.Errorf("%w: a run is already in progress", ErrRootsNotVerified)
	}
	if _, err := s.Verify(ctx, tid, id, kind, actor); err != nil {
		return out, fmt.Errorf("%w: %w", ErrRootsNotVerified, err)
	}
	return out, nil
}

// refuseRoots audits a refused change and returns why. A failed audit is returned with the refusal.
func (s *Service) refuseRoots(ctx context.Context, tid tenant.ID, c Connection, actor authority.Chain, reason string, why error) error {
	err := s.reg.with(ctx, tid, func(ctx context.Context, tx store.Tx) error {
		return s.sink.Append(ctx, tx, s.base(AuditManagedRootsChanged, actor, c, audit.Denied, reason))
	})
	return errors.Join(why, err)
}

// rootsSettable: roots exist only for an AD forest that is not retired.
func rootsSettable(c Connection) error {
	if c.Kind != KindADForest {
		return fmt.Errorf("%w: managed roots apply to an AD forest", ErrInvalid)
	}
	switch c.State {
	case StateDraft, StateVerifying, StateActive, StateSuspended:
		return nil
	}
	return fmt.Errorf("%w: connection is retired", ErrInvalid)
}

// canonRoots parses every root to canonical GUID text and returns the sorted set.
func canonRoots(roots []string) ([]string, error) {
	set := make([]string, 0, len(roots))
	for _, r := range roots {
		g, ok := canonUUID(r)
		if !ok || g == nilGUID {
			return nil, fmt.Errorf("%w: managed root is not an object GUID", ErrInvalid)
		}
		set = append(set, g)
	}
	slices.Sort(set)
	set = slices.Compact(set)
	if len(set) > MaxManagedRoots {
		return nil, ErrTooManyRoots
	}
	return set, nil
}

// ManagedRoots reads the set of a connection of the tenant.
func (r *Registry) ManagedRoots(ctx context.Context, tid tenant.ID, id ID) (m ManagedRoots, err error) {
	err = r.with(ctx, tid, func(ctx context.Context, tx store.Tx) (e error) {
		if _, e = r.s.Get(ctx, tx, id); e != nil {
			return
		}
		m, e = getManagedRoots(ctx, tx, id)
		return
	})
	return m, err
}

func getManagedRoots(ctx context.Context, tx store.Tx, id ID) (ManagedRoots, error) {
	var m ManagedRoots
	err := tx.QueryRow(ctx, `SELECT roots_changed_at FROM public.connection_managed_root_state WHERE connection_id = $1::uuid`,
		string(id)).Scan(&m.ChangedAt)
	if err != nil && !store.IsNoRows(err) {
		return ManagedRoots{}, fmt.Errorf("connection: managed roots: %w", err)
	}
	rows, err := tx.Query(ctx, `SELECT root_guid FROM public.connection_managed_roots WHERE connection_id = $1::uuid ORDER BY root_guid`,
		string(id))
	if err != nil {
		return ManagedRoots{}, fmt.Errorf("connection: managed roots: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var g string
		if err := rows.Scan(&g); err != nil {
			return ManagedRoots{}, fmt.Errorf("connection: managed roots: %w", err)
		}
		m.Roots = append(m.Roots, g)
	}
	if err := rows.Err(); err != nil {
		return ManagedRoots{}, fmt.Errorf("connection: managed roots: %w", err)
	}
	return m, nil
}

func replaceManagedRoots(ctx context.Context, tx store.Tx, id ID, set []string, by string, at time.Time) error {
	if _, err := tx.Exec(ctx, `DELETE FROM public.connection_managed_roots WHERE connection_id = $1::uuid`, string(id)); err != nil {
		return fmt.Errorf("connection: replace managed roots: %w", err)
	}
	for _, g := range set {
		if _, err := tx.Exec(ctx, `INSERT INTO public.connection_managed_roots (tenant_id, connection_id, root_guid, added_by, added_at)
			VALUES (NULLIF(current_setting('app.tenant_id', true), '')::uuid, $1::uuid, $2, $3, $4)`,
			string(id), g, by, at); err != nil {
			return fmt.Errorf("connection: replace managed roots: %w", err)
		}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO public.connection_managed_root_state (tenant_id, connection_id, roots_changed_at)
		VALUES (NULLIF(current_setting('app.tenant_id', true), '')::uuid, $1::uuid, $2)
		ON CONFLICT (tenant_id, connection_id) DO UPDATE SET roots_changed_at = EXCLUDED.roots_changed_at`,
		string(id), at); err != nil {
		return fmt.Errorf("connection: replace managed roots: %w", err)
	}
	return nil
}
