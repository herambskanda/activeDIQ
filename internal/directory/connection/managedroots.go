package connection

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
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

// Errors of a change of the set. None echoes a root.
var (
	ErrTooManyRoots = errors.New("connection: too many managed roots")
	// ErrRootsNotSettable: this connection's kind or state takes no managed roots. It also matches
	// ErrInvalid.
	ErrRootsNotSettable = errors.New("connection: the connection takes no managed roots")
	// ErrRootsNotVerified: the new set is stored, but the verification that follows it did not run. The
	// write families stay not_checked until one does.
	ErrRootsNotVerified = errors.New("connection: managed roots stored but not verified")
)

// Reason codes of a refused change.
const (
	ReasonRootNotFound = "root_not_found"
	ReasonRootTier0    = "root_tier0"
	// ReasonRootClass: rights verified on a leaf object would say nothing about an OU's objects.
	ReasonRootClass = "root_not_container"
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

// ManagedRoots is the set of a connection: sorted canonical GUIDs, and when it last changed (nil if it
// was never set). Evidence of a run started before ChangedAt does not speak for this set.
type ManagedRoots struct {
	Roots     []string
	ChangedAt *time.Time
}

// ReplaceManagedRoots stores set, the canonical set (CanonRoots), as the connection's managed roots,
// in the Step's transaction. It is the only writer of the set and runs only inside an operation
// (ADR-0005 rule 10). plannedBefore is the set the plan showed as current: a different stored set is
// operation.ErrStaleState and nothing is overwritten. The caller has checked every root.
func (Store) ReplaceManagedRoots(ctx context.Context, st step.Step, id ID, set, plannedBefore []string, at time.Time) error {
	if err := st.Valid(); err != nil {
		return err
	}
	if canon, err := CanonRoots(set); err != nil {
		return err
	} else if !slices.Equal(canon, set) {
		return fmt.Errorf("%w: managed roots are not a canonical set", ErrInvalid)
	}
	tx := st.Tx()
	// The row lock serialises concurrent changes, so before and after in the audit event are exact.
	c, _, err := lock(ctx, tx, id)
	if err != nil {
		return err
	}
	if err := RootsSettable(c); err != nil {
		return err
	}
	before, err := getManagedRoots(ctx, tx, id)
	if err != nil {
		return err
	}
	if !slices.Equal(before.Roots, plannedBefore) {
		return fmt.Errorf("connection: managed roots: %w", operation.ErrStaleState)
	}
	return replaceManagedRoots(ctx, tx, id, set, string(st.Actor().Requester.ID), at)
}

// ManagedRoots reads the set in tx. It does not check that the connection exists.
func (Store) ManagedRoots(ctx context.Context, tx store.Tx, id ID) (ManagedRoots, error) {
	if err := requireTenant(ctx, tx); err != nil {
		return ManagedRoots{}, err
	}
	return getManagedRoots(ctx, tx, id)
}

// VerifyAfterRootsChange starts the verification that follows a committed change of the set: a draft
// runs an onboarding check, an active or suspended connection a manual one. ErrRootsNotVerified when
// none ran; the stored set stands either way.
func (s *Service) VerifyAfterRootsChange(ctx context.Context, tid tenant.ID, id ID, actor authority.Chain) error {
	conn, err := s.reg.Get(ctx, tid, id)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrRootsNotVerified, err)
	}
	var kind VerificationKind
	switch conn.State {
	case StateDraft:
		kind = KindOnboarding
	case StateActive, StateSuspended:
		kind = KindManual
	default:
		// A run is in flight; it started before this change.
		return fmt.Errorf("%w: a run is already in progress", ErrRootsNotVerified)
	}
	if _, err := s.Verify(ctx, tid, id, kind, actor); err != nil {
		return fmt.Errorf("%w: %w", ErrRootsNotVerified, err)
	}
	return nil
}

// RootsSettable: roots exist only for an AD forest that is not retired.
func RootsSettable(c Connection) error {
	if c.Kind != KindADForest {
		return fmt.Errorf("%w: %w: only an AD forest has them", ErrInvalid, ErrRootsNotSettable)
	}
	switch c.State {
	case StateDraft, StateVerifying, StateActive, StateSuspended:
		return nil
	}
	return fmt.Errorf("%w: %w: the connection is retired", ErrInvalid, ErrRootsNotSettable)
}

// CanonRoots parses every root to canonical GUID text and returns the sorted set.
func CanonRoots(roots []string) ([]string, error) {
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
