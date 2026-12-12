package operation

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"strings"

	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// The DC pin of an operation (ADR-0005 rule 5 and amendment M2b-F4K P2 to P4). One function chooses a DC
// (firstPin); the result is a sealed handle (Pinned) that every directory read of the pipeline goes
// through, so the DC that is read is the DC that is written.

var (
	// ErrNoPin is a directory read on a Pinned that holds no pin for the target's naming context (a zero
	// Pinned holds none).
	ErrNoPin = errors.New("operation: no DC pin for the target's naming context")
	// ErrDirectoryUnavailable means no DC could be pinned, or the DC an operation is bound to is gone. The
	// caller retries (503). It carries no directory text.
	ErrDirectoryUnavailable = errors.New("operation: directory unavailable")
	// ErrPreconditionFailed means the DC named by an If-Match ETag cannot be pinned (412).
	ErrPreconditionFailed = errors.New("operation: precondition failed")
)

// PinWhy is why a DC is required.
type PinWhy int

const (
	PinChoose    PinWhy = iota // no constraint: the ADM-133 site preference
	PinIfMatch                 // the DC named by the ETag
	PinUndo                    // the DC that wrote the original operation (operations.dsa_guids of undo_of)
	PinPersisted               // the pin of an existing operation (Replan, approval re-plan)
)

// PinNeed is one (connection, naming context) that needs a DC. Exact is a DSA GUID that must be that DC
// ("" chooses); Previous is the host of an earlier pin a non-exact re-plan prefers while it is healthy.
type PinNeed struct {
	Connection string
	NC         authority.NamingContextID
	Exact      string
	Previous   string
	Why        PinWhy
}

// ExactPinner is an optional Pinner capability beside FallbackPinner and SitePinner: pin the writable DC
// whose DSA GUID is dsaGUID, or fail. It never falls back to another DC.
type ExactPinner interface {
	PinExact(ctx context.Context, connection string, nc authority.NamingContextID, dsaGUID string) (DCPin, error)
}

type pinKind int

const (
	kindUnset pinKind = iota // the zero Pinned: refuses every read
	kindAD
	kindStore
	kindOther // Entra and any target that reads no DC
)

// Pinned is the sealed handle of an operation's DC pins. It is the only way to read live facts in the
// pipeline: PlanContext.Facts, authoriseTarget, readTier0 and Apply/Verify authorisation all take one. Go
// cannot forbid the zero value; it fails closed (ErrNoPin). A non-zero Pinned is built only in this file
// (O-F4K.pin).
type Pinned struct {
	port   LiveFacts
	kind   pinKind
	pins   authority.Pins
	dsas   authority.DSAPins
	tenant tenant.ID
	exact  bool
}

func kindOf(d Descriptor) pinKind {
	switch d.Target {
	case TargetAD:
		return kindAD
	case TargetStore:
		return kindStore
	}
	return kindOther
}

// Facts reads live facts on the pinned DC of the target's naming context, and refuses a naming context the
// handle does not hold. It is the PinnedFacts port an Action's Plan sees.
func (p Pinned) Facts(ctx context.Context, q authority.FactsQuery) (authority.Facts, error) {
	switch p.kind {
	case kindUnset:
		return authority.Facts{}, ErrNoPin
	case kindStore:
		if p.port == nil {
			return authority.Facts{}, nil
		}
	}
	if p.port == nil {
		return authority.Facts{}, fmt.Errorf("%w: directory target with no Facts port", ErrInvalid)
	}
	if p.kind == kindAD {
		if nc := q.Target.NC; nc == "" || p.pins[nc] == "" {
			return authority.Facts{}, ErrNoPin
		}
	}
	return p.port.Facts(p.StepCtx(ctx), maps.Clone(p.pins), q)
}

// StepCtx is the ctx of Apply, Verify, Observe and reconcile reads: the tenant, the DSA pins and the pins.
func (p Pinned) StepCtx(ctx context.Context) context.Context {
	ctx = authority.WithTenant(ctx, p.tenant.String())
	ctx = authority.WithDSAPins(ctx, maps.Clone(p.dsas))
	return authority.WithPins(ctx, maps.Clone(p.pins))
}

// PlanCtx is StepCtx plus the marker that makes the read adapter refuse an unpinned read (P4a).
func (p Pinned) PlanCtx(ctx context.Context) context.Context {
	return authority.WithPinRequired(p.StepCtx(ctx))
}

// Pins and DSAs return clones.
func (p Pinned) Pins() authority.Pins    { return maps.Clone(p.pins) }
func (p Pinned) DSAs() authority.DSAPins { return maps.Clone(p.dsas) }

// Host and DSA return the pinned DC of a naming context, or "".
func (p Pinned) Host(nc authority.NamingContextID) string { return p.pins[nc] }
func (p Pinned) DSA(nc authority.NamingContextID) string  { return p.dsas[nc] }

// Exact reports whether a DC of this handle was demanded exactly (If-Match, undo): a re-plan never moves it.
func (p Pinned) Exact() bool { return p.exact }

// withOther returns a copy where only nc's host and DSA are replaced and exact is false. Its one caller is
// readTier0's fallback read (a Tier-0 re-read when the pinned DC cannot answer); the result is never
// persisted and never passed to Plan.
func (p Pinned) withOther(nc authority.NamingContextID, dc DCPin) Pinned {
	q := p
	q.pins, q.dsas = maps.Clone(p.pins), maps.Clone(p.dsas)
	if q.pins == nil {
		q.pins, q.dsas = authority.Pins{}, authority.DSAPins{}
	}
	if q.dsas == nil {
		q.dsas = authority.DSAPins{}
	}
	q.pins[nc], q.dsas[nc] = dc.Host, dc.DSAGUID
	q.exact = false
	return q
}

// pinFromOp is the handle of an existing operation's persisted pins, for Apply, Verify, reconcile and
// Approve. A re-plan goes through firstPin(PinPersisted) instead.
func (r *Runner) pinFromOp(op opRecord, d Descriptor) Pinned {
	return Pinned{port: r.cfg.Facts, kind: kindOf(d), pins: maps.Clone(op.Pins), dsas: maps.Clone(op.DSAs), tenant: op.Tenant, exact: op.PinExact}
}

// pinColumns is the JSON of operations.pins and operations.dsa_guids for a handle; a handle that holds
// no pin writes {}.
func pinColumns(p Pinned) (pins, dsas string) {
	pj, _ := json.Marshal(nonNilPins(p.pins), json.Deterministic(true))
	dj, _ := json.Marshal(nonNilDSAs(p.dsas), json.Deterministic(true))
	return string(pj), string(dj)
}

func nonNilPins(p authority.Pins) authority.Pins {
	if p == nil {
		return authority.Pins{}
	}
	return p
}

func nonNilDSAs(p authority.DSAPins) authority.DSAPins {
	if p == nil {
		return authority.DSAPins{}
	}
	return p
}

// storePinned is the handle of the Store run path: kind store, no pins, a nil port is legitimate.
func (r *Runner) storePinned(t tenant.ID) Pinned {
	return Pinned{port: r.cfg.Facts, kind: kindStore, tenant: t}
}

// pinnedOf builds a handle over an explicit pin set (a chunk's, or a request's own Pins).
func (r *Runner) pinnedOf(d Descriptor, t tenant.ID, pins authority.Pins, dsas authority.DSAPins, exact bool) Pinned {
	return Pinned{port: r.cfg.Facts, kind: kindOf(d), pins: maps.Clone(pins), dsas: maps.Clone(dsas), tenant: t, exact: exact}
}

// firstPin pins one DC per distinct (Connection, NC) of needs, for chain. Choose and Persisted without an
// Exact take the site preference (SitePinner.PinPreferring) when the requester has sites, else Pin. Exact
// uses ExactPinner.PinExact: a Pinner without it, a DC not listed, down, an RODC or malformed is an error,
// never Pin. The result is not persisted here; the caller records pins, dsa_guids and pin_exact.
func (r *Runner) firstPin(ctx context.Context, t tenant.ID, d Descriptor, chain authority.Chain, needs []PinNeed) (Pinned, error) {
	out := Pinned{port: r.cfg.Facts, kind: kindOf(d), pins: authority.Pins{}, dsas: authority.DSAPins{}, tenant: t}
	if len(needs) == 0 {
		return out, nil
	}
	if r.cfg.Pinner == nil {
		return Pinned{}, fmt.Errorf("%w: no DC pinner wired", ErrInvalid)
	}
	pctx := authority.WithTenant(ctx, t.String()) // the operation's own tenant always wins over the caller's ctx
	var sites []string
	sitesRead := false
	for _, n := range needs {
		if n.NC == "" || out.pins[n.NC] != "" {
			continue
		}
		var pin DCPin
		var err error
		switch {
		case n.Exact != "":
			ep, ok := r.cfg.Pinner.(ExactPinner)
			if !ok {
				return Pinned{}, fmt.Errorf("%w: the DC pinner cannot pin an exact DC", ErrInvalid)
			}
			if pin, err = ep.PinExact(pctx, n.Connection, n.NC, n.Exact); err != nil {
				if n.Why == PinIfMatch {
					return Pinned{}, ErrPreconditionFailed
				}
				return Pinned{}, ErrDirectoryUnavailable
			}
			out.exact = true
		default:
			if !sitesRead && r.cfg.Sites != nil {
				if sites, err = r.cfg.Sites.PreferredSites(pctx, chain); err != nil {
					return Pinned{}, fmt.Errorf("reading site preferences: %w", err)
				}
				sitesRead = true
			}
			if sp, ok := r.cfg.Pinner.(SitePinner); ok && len(sites) > 0 {
				pin, err = sp.PinPreferring(pctx, n.Connection, n.NC, n.Previous, sites)
			} else {
				pin, err = r.cfg.Pinner.Pin(pctx, n.Connection, n.NC, n.Previous)
			}
			if err != nil {
				return Pinned{}, ErrDirectoryUnavailable
			}
		}
		if pin.Host == "" || !validDSAGUID(pin.DSAGUID) {
			return Pinned{}, fmt.Errorf("pinning a DC: %w: pin lacks a host or a valid DSA GUID", ErrInvalid)
		}
		if n.Exact != "" && !strings.EqualFold(pin.DSAGUID, n.Exact) {
			return Pinned{}, ErrDirectoryUnavailable // an exact pin that answered with another DC is no pin
		}
		out.pins[n.NC], out.dsas[n.NC] = pin.Host, pin.DSAGUID
	}
	return out, nil
}

// missingNeeds is the PinNeed of every naming context the steps write that the handle does not hold.
func missingNeeds(d Descriptor, steps []StepPlan, have Pinned) []PinNeed {
	if d.Target != TargetAD {
		return nil
	}
	var needs []PinNeed
	for _, sp := range steps {
		if len(sp.Diff) == 0 && !sp.KindOnly {
			continue
		}
		if nc := sp.Target.NC; nc != "" && have.Host(nc) == "" {
			needs = append(needs, PinNeed{Connection: sp.Target.Connection, NC: nc, Why: PinChoose})
		}
	}
	return needs
}

// mergePins returns have with the contexts of got added; a context have holds keeps its pin (rule 5).
func mergePins(have, got Pinned) Pinned {
	out := have
	out.pins, out.dsas = have.Pins(), have.DSAs()
	if out.pins == nil {
		out.pins, out.dsas = authority.Pins{}, authority.DSAPins{}
	}
	for nc, h := range got.pins {
		if out.pins[nc] == "" {
			out.pins[nc], out.dsas[nc] = h, got.dsas[nc]
		}
	}
	return out
}

// completePins is TRANSITIONAL and is deleted by K-S3: until the Addresser names the targets of an input
// before Plan (P1), the naming contexts of a first plan are known only from its steps, so the DCs of the
// contexts the handle does not hold yet are pinned here, after Plan, exactly once, by firstPin (never in
// evaluateItems). A context already held keeps its pin (rule 5). The pin is persisted by persistPlan.
func (r *Runner) completePins(ctx context.Context, t tenant.ID, d Descriptor, chain authority.Chain, steps []StepPlan, have Pinned) (Pinned, error) {
	needs := missingNeeds(d, steps, have)
	if len(needs) == 0 {
		return have, nil
	}
	got, err := r.firstPin(ctx, t, d, chain, needs)
	if err != nil {
		return Pinned{}, err
	}
	return mergePins(have, got), nil
}

// claimChunkPins chooses the pins of a chunk's naming contexts (P3). Chunks run in parallel and their
// plan transactions are READ ONLY, so the choice has its own transaction. A candidate is chosen with
// firstPin outside any transaction (DC discovery can take as long as the per-DC read bound and must not
// hold the operation row); then, under SELECT ... FOR UPDATE on the row, a naming context already held
// keeps its pin and the candidate is dropped, otherwise it is written for that context only (a merge of
// the one key, never an overwrite of a held one). The loser never reads on its candidate. It returns the
// handle of the row's pins. ErrConflict means the plan was cancelled or re-planned meanwhile.
func (r *Runner) claimChunkPins(ctx context.Context, t tenant.ID, op opRecord, d Descriptor, steps []StepPlan, have Pinned) (Pinned, error) {
	needs := missingNeeds(d, steps, have)
	if len(needs) == 0 {
		return have, nil
	}
	cand, err := r.firstPin(ctx, t, d, op.Chain, needs)
	if err != nil {
		return Pinned{}, err
	}
	var out Pinned
	err = r.cfg.DB.WithTenant(ctx, t, func(ctx context.Context, tx store.Tx) error {
		cur, err := loadOp(ctx, tx, t, op.ID, true)
		if err != nil {
			return err
		}
		if cur.State != OpPlanning || cur.Revision != op.Revision {
			return ErrConflict
		}
		for nc, host := range cand.pins {
			if cur.Pins[nc] != "" {
				continue // a sibling chunk won this naming context
			}
			if _, err := tx.Exec(ctx, `UPDATE public.operations SET pins = pins || jsonb_build_object($3::text, $4::text),
  dsa_guids = dsa_guids || jsonb_build_object($3::text, $5::text), updated_at = now()
WHERE tenant_id = $1::uuid AND id = $2::uuid`, t.String(), op.ID, string(nc), host, cand.dsas[nc]); err != nil {
				return fmt.Errorf("operation: recording chunk pin: %w", err)
			}
			if cur.Pins == nil {
				cur.Pins, cur.DSAs = authority.Pins{}, authority.DSAPins{}
			}
			cur.Pins[nc], cur.DSAs[nc] = host, cand.dsas[nc]
		}
		out = r.pinFromOp(cur, d)
		return nil
	})
	return out, err
}

// replanPin is firstPin(PinPersisted) for the pins an operation holds, before a re-plan. On a pin_exact
// operation every held pin is demanded exactly (ErrDirectoryUnavailable when its DC is gone, never another
// DC). Otherwise the previous host is preferred while it is healthy and a new DC is chosen only when it is
// not. A held naming context with no planned step (no connection on record) keeps its pin: nothing was
// planned on it.
func (r *Runner) replanPin(ctx context.Context, t tenant.ID, op opRecord, d Descriptor, conns map[authority.NamingContextID]string) (Pinned, error) {
	have := r.pinFromOp(op, d)
	var needs []PinNeed
	for nc, host := range op.Pins {
		conn, ok := conns[nc]
		if !ok || conn == "" {
			continue
		}
		n := PinNeed{Connection: conn, NC: nc, Previous: host, Why: PinPersisted}
		if op.PinExact {
			n.Exact = op.DSAs[nc]
			if n.Exact == "" {
				return Pinned{}, ErrDirectoryUnavailable
			}
		}
		needs = append(needs, n)
	}
	if len(needs) == 0 {
		return have, nil
	}
	got, err := r.firstPin(ctx, t, d, op.Chain, needs)
	if err != nil {
		return Pinned{}, err
	}
	out := have
	out.pins, out.dsas = have.Pins(), have.DSAs()
	maps.Copy(out.pins, got.pins)
	maps.Copy(out.dsas, got.dsas)
	return out, nil
}
