package operation

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// Preauth: who may touch the objects an input names, decided before any DC is chosen or read (ADR-0005
// amendment M2b-F4K P4). The order, the same for a submit and (F4) a preview, undo and re-plan:
// idempotency lookup -> Addressed -> preauthScope (database and inventory only) -> firstPin ->
// preauthLive (the one live read, on the pin) -> INSERT with the pin -> Plan on the pin.
//
// A refusal is a uniform ErrNotFound, for a missing object and a refused one alike, so a caller learns
// nothing about what exists. A read error at preauthLive is ErrDirectoryUnavailable: the GUID already
// passed scope, so the answer is no oracle.

// RefSource is where a resolved ref came from.
type RefSource int

const (
	SourceInventory RefSource = iota // the synced inventory knows the object
	SourceRecorded                   // an earlier operation of the same requester created, moved or restored it
)

// ResolvedRef is an addressed object with its naming context resolved.
type ResolvedRef struct {
	AddressedRef
	Source RefSource
	// NC is the naming context from the inventory row or the recorded ref, never the caller's guess.
	NC        authority.NamingContextID
	Ancestors []string
}

// target is the ref's TargetRef with the resolved naming context.
func (rr ResolvedRef) target() authority.TargetRef {
	t := rr.Ref
	t.NC = rr.NC
	return t
}

// addressedRefs asks the Action for the objects of an input (one unit) and flattens them. A decode error
// or a ref without a connection or a GUID is ErrInvalid (400).
func (r *Runner) addressedRefs(ctx context.Context, act Action, in Input) ([]AddressedRef, error) {
	ad, ok := act.(Addresser)
	if !ok {
		return nil, fmt.Errorf("%w: %q does not implement Addresser", ErrInvalid, act.Describe().ID)
	}
	units, err := ad.Addressed(ctx, in, r.cfg.Scope, 0, 1)
	if err != nil {
		if errors.Is(err, ErrInvalid) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: input does not name its objects", ErrInvalid)
	}
	var refs []AddressedRef
	for _, u := range units {
		for _, ref := range u.Refs {
			if ref.Ref.Connection == "" || ref.Ref.GUID == "" {
				return nil, fmt.Errorf("%w: an addressed object needs a connection and a GUID", ErrInvalid)
			}
			refs = append(refs, ref)
		}
	}
	if len(refs) == 0 {
		// An Action that names nothing and did not declare NoRefs (and so is not listed in addressed-none.json)
		// is a defect, not an input error to be found later as a blocked item.
		if nr, ok := act.(noRefsAction); !ok || !nr.declaresNoRefs() {
			return nil, fmt.Errorf("%w: %q names no objects and does not declare NoRefs", ErrInvalid, act.Describe().ID)
		}
	}
	return refs, nil
}

// preauthRefusal is a preauth refusal: the uniform not-found to the caller, and the object the caller named
// for the audit denial. It carries only the ref as submitted, never a naming context, ancestry or class the
// inventory knew, so the event is no oracle either.
type preauthRefusal struct{ Ref authority.TargetRef }

func (e *preauthRefusal) Error() string { return ErrNotFound.Error() }
func (e *preauthRefusal) Unwrap() error { return ErrNotFound }

// refuse is the refusal of one addressed ref.
func refuse(ref AddressedRef) error {
	return &preauthRefusal{Ref: authority.TargetRef{Connection: ref.Ref.Connection, GUID: ref.Ref.GUID}}
}

// pendingRef is a ref whose inventory row decides scope once the authorizer has run, outside the transaction.
type pendingRef struct {
	rr    ResolvedRef
	facts authority.Facts
	check bool // the authorizer must allow every preauth permission over facts
}

// preauthScope resolves each ref's naming context and decides scope for the step targets from the
// inventory (one batched read) or a recorded ref of the requester. It reads no directory itself. op
// carries the tenant and the chain: the requester is op.Chain, never an approver or a sweeper. The
// authorizer may still read a scope root live, unpinned: preauth precedes the pin, so that read only
// pre-filters and is decided again on the pin at evaluate and apply (residual R-ROOT-PRE, pin-callers.json).
//
// The database is read in one short transaction, which is closed before the authorizer runs: the authorizer
// opens connections of its own, so running it inside the transaction needs two or three connections per
// submit and starves the pool. A refusal is ErrNotFound; any other authorizer error is
// ErrDirectoryUnavailable (503), never a not-found that would look like a missing object.
func (r *Runner) preauthScope(ctx context.Context, op opRecord, d Descriptor, refs []AddressedRef) ([]ResolvedRef, error) {
	if len(refs) == 0 {
		return nil, nil
	}
	if r.cfg.Scope == nil {
		return nil, fmt.Errorf("%w: %q names objects but the runner has no inventory scope reader", ErrInvalid, d.ID)
	}
	perms := preauthPerms(d)
	var pend []pendingRef
	err := r.cfg.DB.WithTenant(ctx, op.Tenant, func(ctx context.Context, tx store.Tx) error {
		qs := make([]authority.FactsQuery, len(refs))
		for i, ref := range refs {
			var q authority.FactsQuery
			for j, p := range perms {
				pq := r.cfg.Authz.FactsQuery(op.Chain, p, ref.Ref)
				if j == 0 {
					q = pq
					continue
				}
				var err error
				if q, err = q.Union(pq); err != nil {
					return fmt.Errorf("%w: preauth queries cannot be merged", ErrInvalid)
				}
			}
			q.Target, q.Ancestry = ref.Ref, true
			qs[i] = q
		}
		facts, err := r.cfg.Scope.InventoryFacts(ctx, tx, op.Tenant, qs)
		if err != nil {
			return fmt.Errorf("operation: reading inventory scope: %w", err)
		}
		if len(facts) != len(refs) {
			return fmt.Errorf("%w: the scope reader answered %d of %d objects", ErrInvalid, len(facts), len(refs))
		}
		pend = make([]pendingRef, 0, len(refs))
		for i, ref := range refs {
			p, err := r.resolveRef(ctx, tx, op, d, ref, facts[i])
			if err != nil {
				return err
			}
			pend = append(pend, p)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	out := make([]ResolvedRef, 0, len(pend))
	for _, p := range pend {
		if p.check {
			for _, perm := range perms {
				if err := r.recheck(ctx, op.Tenant, op.Chain, perm, p.rr.target(), p.facts); err != nil {
					if errors.Is(err, authority.ErrDenied) {
						return nil, refuse(p.rr.AddressedRef)
					}
					return nil, fmt.Errorf("%w: the authorizer could not decide", ErrDirectoryUnavailable)
				}
			}
			p.rr.Ancestors = p.facts.Ancestors
		}
		out = append(out, p.rr)
	}
	return out, nil
}

// resolveRef decides one ref from its inventory answer. The requester's recorded ref (a create, move or
// restore of theirs) decides instead when the inventory cannot, or was observed before it: a stale row must
// not decide the requester's own move. A recorded step target is verified live by preauthLive. It reads the
// database only; the authorizer runs after the transaction (pendingRef.check).
func (r *Runner) resolveRef(ctx context.Context, tx store.Tx, op opRecord, d Descriptor, ref AddressedRef, inv InventoryFacts) (pendingRef, error) {
	rr := ResolvedRef{AddressedRef: ref}
	if ref.Deleted {
		return restorePending(rr, d, inv)
	}
	rec, recorded, err := recordedTarget(ctx, tx, op, ref.Ref.Connection, ref.Ref.GUID)
	if err != nil {
		return pendingRef{}, err
	}
	newer := recorded && !ref.AlsoAuthorized && rec.RecordedAt.After(inv.ObservedAt)
	ncOK := inv.NC != "" || d.Target != TargetAD // an AD row with no naming context carrier decides nothing
	if inv.Found && ncOK && !newer {
		if ref.Ref.NC != "" && inv.NC != "" && !strings.EqualFold(string(ref.Ref.NC), string(inv.NC)) {
			return pendingRef{}, refuse(ref) // the inventory's naming context wins; a different caller guess is no object
		}
		rr.NC, rr.Source = inv.NC, SourceInventory
		if ref.AlsoAuthorized {
			return pendingRef{rr: rr}, nil // known is enough: no scope rule decides it before Plan (see AddressedRef)
		}
		if inv.Facts.AncestorsComplete {
			return pendingRef{rr: rr, facts: inv.Facts, check: true}, nil
		}
		// ancestry not complete: the inventory decides nothing and fails closed unless a recorded ref covers it
	}
	if !recorded || (ref.Ref.NC != "" && !strings.EqualFold(string(ref.Ref.NC), string(rec.NC))) {
		return pendingRef{}, refuse(ref)
	}
	rr.NC, rr.Source, rr.Ancestors = rec.NC, SourceRecorded, nil
	return pendingRef{rr: rr}, nil
}

// restorePending decides a restore's target: by its last known parent for a deleted row, or by its own chain
// while the inventory has not yet seen the deletion. No recorded ref covers it (that path's live read does not
// see deleted objects), so anything the inventory cannot prove is refused.
func restorePending(rr ResolvedRef, d Descriptor, inv InventoryFacts) (pendingRef, error) {
	facts := inv.Facts
	if inv.Deleted {
		facts = inv.LastKnown
	}
	if !inv.Found || !facts.Exists || !facts.AncestorsComplete || (d.Target == TargetAD && inv.NC == "") ||
		(rr.Ref.NC != "" && inv.NC != "" && !strings.EqualFold(string(rr.Ref.NC), string(inv.NC))) {
		return pendingRef{}, refuse(rr.AddressedRef)
	}
	rr.NC, rr.Source = inv.NC, SourceInventory
	return pendingRef{rr: rr, facts: facts, check: true}, nil
}

// recordedTarget is the object the requester of op created, moved or restored earlier (operation_directory_refs,
// P7): its naming context and container. The requester is op.Chain.Requester.ID, so a re-plan or a sweep
// never takes the identity of an approver or of the sweeper. It is a database read only.
func recordedTarget(ctx context.Context, tx store.Tx, op opRecord, connection, guid string) (DirectoryRef, bool, error) {
	if !uuidText.MatchString(strings.ToLower(guid)) {
		return DirectoryRef{}, false, nil // a malformed GUID names no object: the uniform not-found, not a cast error
	}
	var (
		ref       DirectoryRef
		container *string
		recorded  time.Time
	)
	err := tx.QueryRow(ctx, `SELECT r.naming_context, r.class, r.kind, r.container_guid::text, r.recorded_at
FROM public.operation_directory_refs r
JOIN public.operations o ON o.tenant_id = r.tenant_id AND o.id = r.operation_id
WHERE r.tenant_id = $1::uuid AND r.connection_id = $2 AND r.object_guid = $3::uuid AND o.requester_id = $4
ORDER BY r.recorded_at DESC LIMIT 1`, op.Tenant.String(), connection, guid, string(op.Chain.Requester.ID)).
		Scan(&ref.NC, &ref.Class, &ref.Kind, &container, &recorded)
	if store.IsNoRows(err) {
		return DirectoryRef{}, false, nil
	}
	if err != nil {
		return DirectoryRef{}, false, fmt.Errorf("operation: reading recorded target: %w", err)
	}
	ref.Object, ref.Connection, ref.RecordedAt = guid, connection, recorded
	if container != nil {
		ref.Container = *container
	}
	return ref, true, nil
}

// pinNeedsOf is the DC every resolved naming context of an AD operation needs: one need per distinct
// (connection, naming context). Entra and Store operations pin nothing.
func pinNeedsOf(d Descriptor, rs []ResolvedRef) []PinNeed {
	if d.Target != TargetAD {
		return nil
	}
	type key struct {
		conn string
		nc   authority.NamingContextID
	}
	seen := map[key]bool{}
	var needs []PinNeed
	for _, rr := range rs {
		k := key{rr.Ref.Connection, rr.NC}
		if rr.NC == "" || seen[k] {
			continue
		}
		seen[k] = true
		needs = append(needs, PinNeed{Connection: rr.Ref.Connection, NC: rr.NC, Why: PinChoose})
	}
	return needs
}

// preauthLive is the one live read of preauth, on the pin: it decides a recorded step target, which the
// inventory has not seen, from the pinned DC's facts. A refusal is ErrNotFound; a read error is
// ErrDirectoryUnavailable (503), never another DC.
func (r *Runner) preauthLive(ctx context.Context, op opRecord, d Descriptor, pin Pinned, rs []ResolvedRef) error {
	for _, rr := range rs {
		if rr.Source != SourceRecorded || rr.AlsoAuthorized {
			continue
		}
		switch reason := r.authoriseTarget(ctx, op.Tenant, op.Chain, d.Permission, rr.target(), pin); reason {
		case "":
		case blockTier0, blockDenied:
			return refuse(rr.AddressedRef)
		default:
			return ErrDirectoryUnavailable
		}
	}
	return nil
}

// auditPreauthRefusal leaves one denial event for a preauth refusal and returns the uniform not-found
// unchanged for the caller: it names the actor, the action and the ref as submitted, with reason
// preauth_refused, and nothing the inventory knew. Any other error passes through. The event is written
// in a fresh transaction (no row exists yet), as every other refusal of a submit is.
func (u *run) auditPreauthRefusal(ctx context.Context, err error) error {
	var pr *preauthRefusal
	if !errors.As(err, &pr) {
		return err
	}
	u.reason, u.outcome, u.failTgt = reasonPreauthRefused, audit.Denied, pr.Ref
	return u.recordFailure(ctx, ErrNotFound)
}

// reasonPreauthRefused is the audit and plan_failed reason of a preauth refusal.
const reasonPreauthRefused = "preauth_refused"

// opForPreauth is the record preauth runs for before a row exists: the tenant and the chain a submit
// carries. Preauth takes an opRecord, not a principal, so a re-plan cannot pass an approver by mistake.
func opForPreauth(t tenant.ID, chain authority.Chain, action ActionID) opRecord {
	return opRecord{Tenant: t, Chain: chain, Action: action}
}
