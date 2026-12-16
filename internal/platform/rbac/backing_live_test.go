package rbac

import (
	"context"
	"errors"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

type fixedAccts map[ObjectRef][]string

func (f fixedAccts) AccountsBackedBy(_ context.Context, _ tenant.ID, o ObjectRef) ([]string, error) {
	return f[o], nil
}

type failPeers struct{ err error }

func (f failPeers) PeersOf(context.Context, tenant.ID, ObjectRef) ([]ObjectRef, error) {
	return nil, f.err
}

func TestBackingIsIncompleteWhenASourceWasNotReadInFull(t *testing.T) {
	tn, _ := tenant.Parse("11111111-1111-4111-8111-111111111111")
	b, err := NewBacking(fixedAccts{}, failPeers{ErrSourceIncomplete})
	if err != nil {
		t.Fatal(err)
	}
	got, err := b.BackedBy(context.Background(), tn, authority.TargetRef{Connection: conn, GUID: ouC})
	if err != nil || got.Complete {
		t.Fatalf("incomplete peers: %+v %v", got, err)
	}
	b, _ = NewBacking(fixedAccts{}, failPeers{errors.New("db down")})
	if _, err := b.BackedBy(context.Background(), tn, authority.TargetRef{Connection: conn, GUID: ouC}); err == nil {
		t.Fatal("a read error must be an error, never an empty answer")
	}
	if _, err := NewBacking(nil, failPeers{}); err == nil {
		t.Fatal("nil account index accepted")
	}
}

type factsFn func(authority.FactsQuery) (authority.Facts, error)

func (f factsFn) Facts(_ context.Context, pins authority.Pins, q authority.FactsQuery) (authority.Facts, error) {
	if pins != nil {
		return authority.Facts{}, errors.New("a root read must not carry pins")
	}
	return f(q)
}

func TestRootResolverReadsAncestryLive(t *testing.T) {
	tn, _ := tenant.Parse("11111111-1111-4111-8111-111111111111")
	var asked authority.FactsQuery
	r, err := NewRootResolver(factsFn(func(q authority.FactsQuery) (authority.Facts, error) {
		asked = q
		return authority.Facts{Exists: true, Ancestors: []string{ouC, ncHead}, AncestorsComplete: true}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	sr, err := r.Resolve(context.Background(), tn, Root{Kind: OUSubtree, Connection: conn, GUID: ouCSub})
	if err != nil || !sr.Complete || len(sr.Ancestors) != 2 {
		t.Fatalf("resolve = %+v %v", sr, err)
	}
	if !asked.Ancestry || asked.Target.GUID != ouCSub || asked.Target.Connection != conn {
		t.Fatalf("query = %+v", asked)
	}
	// A connection-level root is read from nowhere.
	sr, err = r.Resolve(context.Background(), tn, Root{Kind: Tier0Scope, Connection: conn, GUID: conn})
	if err != nil || !sr.Complete || len(sr.Ancestors) != 0 {
		t.Fatalf("tier0 root = %+v %v", sr, err)
	}

	// Fail closed: read error, vanished root, incomplete chain, bad kind, no connection.
	for name, f := range map[string]func(authority.FactsQuery) (authority.Facts, error){
		"error":    func(authority.FactsQuery) (authority.Facts, error) { return authority.Facts{}, errors.New("no DC") },
		"vanished": func(authority.FactsQuery) (authority.Facts, error) { return authority.Facts{}, nil },
		"bad parent": func(authority.FactsQuery) (authority.Facts, error) {
			return authority.Facts{Exists: true, Ancestors: []string{"x"}, AncestorsComplete: true}, nil
		},
	} {
		r, _ := NewRootResolver(factsFn(f))
		if _, err := r.Resolve(context.Background(), tn, Root{Kind: OUSubtree, Connection: conn, GUID: ouCSub}); err == nil {
			t.Errorf("%s: resolved", name)
		}
	}
	r, _ = NewRootResolver(factsFn(func(authority.FactsQuery) (authority.Facts, error) { return authority.Facts{Exists: true}, nil }))
	if sr, err := r.Resolve(context.Background(), tn, Root{Kind: OUSubtree, Connection: conn, GUID: ouCSub}); err != nil || sr.Complete {
		t.Errorf("incomplete chain must not be Complete: %+v %v", sr, err)
	}
	if _, err := r.Resolve(context.Background(), tn, Root{Kind: "weird", Connection: conn, GUID: ouCSub}); err == nil {
		t.Error("unknown kind resolved")
	}
	if _, err := r.Resolve(context.Background(), tn, Root{Kind: OUSubtree, GUID: ouCSub}); err == nil {
		t.Error("root without connection resolved")
	}
}

// pinFacts records the pins and the query of the one read it answers.
type pinFacts struct {
	pins authority.Pins
	q    authority.FactsQuery
}

func (f *pinFacts) Facts(_ context.Context, pins authority.Pins, q authority.FactsQuery) (authority.Facts, error) {
	f.pins, f.q = pins, q
	return authority.Facts{Exists: true, AncestorsComplete: true}, nil
}

func pinnedCtx(nc string) context.Context {
	return authority.WithPins(context.Background(), authority.Pins{authority.NamingContextID(nc): "dc1.lab.example"})
}

// A root that heads a naming context the operation is pinned in is read on that DC (25a).
func TestBackingGuardRootSameNcReadOnPinnedDsa(t *testing.T) {
	tn, _ := tenant.Parse("11111111-1111-4111-8111-111111111111")
	f := &pinFacts{}
	r, _ := NewRootResolver(f)
	if _, err := r.Resolve(pinnedCtx(ncHead), tn, Root{Kind: NamingContext, Connection: conn, GUID: ncHead}); err != nil {
		t.Fatal(err)
	}
	if f.pins[authority.NamingContextID(ncHead)] != "dc1.lab.example" || f.q.Target.NC != authority.NamingContextID(ncHead) {
		t.Fatalf("root read not pinned: pins=%v query=%+v", f.pins, f.q)
	}
}

// A root in another naming context is read unpinned under rule R-ROOT, and its chain is complete only
// when that read says so.
func TestBackingGuardRootOtherNcUnderRRoot(t *testing.T) {
	tn, _ := tenant.Parse("11111111-1111-4111-8111-111111111111")
	f := &pinFacts{}
	r, _ := NewRootResolver(f)
	if _, err := r.Resolve(pinnedCtx(ouC), tn, Root{Kind: NamingContext, Connection: conn, GUID: ncHead}); err != nil {
		t.Fatal(err)
	}
	if f.pins != nil || f.q.Target.NC != "" {
		t.Fatalf("a root outside the pinned contexts must be read under R-ROOT: pins=%v query=%+v", f.pins, f.q)
	}
}

// The Store grant path (delegation Grants.Grant/Revoke -> holdsOver) runs on storePinned(t).StepCtx, which
// carries no pins: every root is read under R-ROOT.
func TestBackingGuardGrantPathUnderRRoot(t *testing.T) {
	tn, _ := tenant.Parse("11111111-1111-4111-8111-111111111111")
	f := &pinFacts{}
	r, _ := NewRootResolver(f)
	if _, err := r.Resolve(authority.WithPins(context.Background(), authority.Pins{}), tn, Root{Kind: NamingContext, Connection: conn, GUID: ncHead}); err != nil {
		t.Fatal(err)
	}
	if len(f.pins) != 0 || f.q.Target.NC != "" {
		t.Fatalf("an empty pin set must read under R-ROOT: pins=%v", f.pins)
	}
}

type fixedNC struct {
	nc authority.NamingContextID
	ok bool
}

func (f fixedNC) NCOf(context.Context, tenant.ID, string, string) (authority.NamingContextID, bool, error) {
	return f.nc, f.ok, nil
}

// An OU root whose inventory row names a naming context the operation is pinned in is read on that DC (25a).
func TestBackingGuardOURootNcFromInventoryReadOnPinnedDsa(t *testing.T) {
	tn, _ := tenant.Parse("11111111-1111-4111-8111-111111111111")
	f := &pinFacts{}
	r, _ := NewRootResolver(f, WithRootNCs(fixedNC{nc: authority.NamingContextID(ncHead), ok: true}))
	if _, err := r.Resolve(pinnedCtx(ncHead), tn, Root{Kind: OUSubtree, Connection: conn, GUID: ouC}); err != nil {
		t.Fatal(err)
	}
	if f.pins[authority.NamingContextID(ncHead)] != "dc1.lab.example" || f.q.Target.NC != authority.NamingContextID(ncHead) {
		t.Fatalf("OU root read not pinned: pins=%v query=%+v", f.pins, f.q)
	}
}

// An OU root the inventory does not know, or one in a context the operation holds no pin for, is R-ROOT.
func TestBackingGuardOURootUnknownOrOtherNcUnderRRoot(t *testing.T) {
	tn, _ := tenant.Parse("11111111-1111-4111-8111-111111111111")
	for name, n := range map[string]fixedNC{"unknown": {}, "other": {nc: "ffffffff-ffff-4fff-8fff-ffffffffffff", ok: true}} {
		f := &pinFacts{}
		r, _ := NewRootResolver(f, WithRootNCs(n))
		if _, err := r.Resolve(pinnedCtx(ncHead), tn, Root{Kind: OUSubtree, Connection: conn, GUID: ouC}); err != nil {
			t.Fatal(err)
		}
		if f.pins != nil || f.q.Target.NC != "" {
			t.Errorf("%s: must be read under R-ROOT: pins=%v query=%+v", name, f.pins, f.q)
		}
	}
}
