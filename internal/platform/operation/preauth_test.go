package operation

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

const (
	pcConn = "c1"
	pcNC   = authority.NamingContextID("11111111-1111-4111-8111-111111111111")
	pcObj  = "22222222-2222-4222-8222-222222222222"
	pcPar  = "33333333-3333-4333-8333-333333333333"
)

// recTx is a transaction whose one QueryRow (recordedTarget) answers from rec, or "no rows".
type recTx struct {
	storetest.FakeTx
	rec *DirectoryRef
}

type recRow struct{ rec *DirectoryRef }

func (r recRow) Scan(dest ...any) error {
	if r.rec == nil {
		return pgx.ErrNoRows
	}
	*dest[0].(*authority.NamingContextID) = r.rec.NC
	*dest[1].(*string) = r.rec.Class
	*dest[2].(*string) = r.rec.Kind
	*dest[3].(**string) = nil
	*dest[4].(*time.Time) = r.rec.RecordedAt
	return nil
}

func (t *recTx) QueryRow(context.Context, string, ...any) pgx.Row { return recRow{t.rec} }

type recDB struct{ tx *recTx }

func (d recDB) WithTenant(ctx context.Context, _ tenant.ID, fn func(context.Context, store.Tx) error) error {
	return fn(ctx, d.tx)
}

// scopeRec is an inventory that records the GUIDs it was asked about.
type scopeRec struct {
	by    map[string]InventoryFacts
	asked []string
}

func (s *scopeRec) InventoryFacts(_ context.Context, _ store.Tx, _ tenant.ID, qs []authority.FactsQuery) ([]InventoryFacts, error) {
	out := make([]InventoryFacts, len(qs))
	for i, q := range qs {
		s.asked = append(s.asked, q.Target.GUID)
		if !q.Ancestry {
			return nil, errors.New("preauth must ask for the ancestry")
		}
		out[i] = s.by[q.Target.GUID]
	}
	return out, nil
}

// noLiveFacts fails the test on any directory read.
type noLiveFacts struct{ t *testing.T }

func (n noLiveFacts) Facts(context.Context, authority.Pins, authority.FactsQuery) (authority.Facts, error) {
	n.t.Helper()
	n.t.Error("preauthScope read a directory")
	return authority.Facts{}, errors.New("read")
}

func known(nc authority.NamingContextID, complete bool) InventoryFacts {
	return InventoryFacts{Found: true, NC: nc, Facts: authority.Facts{Exists: true, AncestorsComplete: complete}}
}

func preauthRunner(t *testing.T, sc ScopeReader, az *authzFake, rec *DirectoryRef) (*Runner, opRecord) {
	t.Helper()
	tn := tenant.New()
	r := &Runner{cfg: Config{DB: recDB{&recTx{rec: rec}}, Authz: az, Scope: sc, Facts: noLiveFacts{t}}}
	return r, opForPreauth(tn, authority.Chain{Requester: authority.Principal{ID: "alice", Kind: authority.Human}}, "ad.user.set")
}

var userD = Descriptor{ID: "ad.user.set", Permission: "p", Target: TargetAD}

func ref(guid string, nc authority.NamingContextID, also bool) AddressedRef {
	return AddressedRef{Ref: authority.TargetRef{Connection: pcConn, GUID: guid, Class: "user", NC: nc}, AlsoAuthorized: also}
}

func TestPreauthScopeZeroDirectoryReads(t *testing.T) {
	sc := &scopeRec{by: map[string]InventoryFacts{pcObj: known(pcNC, true)}}
	r, op := preauthRunner(t, sc, &authzFake{}, nil)
	rs, err := r.preauthScope(context.Background(), op, userD, []AddressedRef{ref(pcObj, "", false)})
	if err != nil || len(rs) != 1 || rs[0].NC != pcNC || rs[0].Source != SourceInventory {
		t.Fatalf("resolved = %+v, %v", rs, err)
	}
}

func TestPreauthUsesAddressedRefsOnly(t *testing.T) {
	sc := &scopeRec{by: map[string]InventoryFacts{pcObj: known(pcNC, true), pcPar: known(pcNC, true)}}
	r, op := preauthRunner(t, sc, &authzFake{}, nil)
	if _, err := r.preauthScope(context.Background(), op, userD, []AddressedRef{ref(pcObj, pcNC, false)}); err != nil {
		t.Fatal(err)
	}
	if len(sc.asked) != 1 || sc.asked[0] != pcObj {
		t.Fatalf("inventory asked about %v, want only the addressed object", sc.asked)
	}
}

func TestAddressedNcMismatchIs404(t *testing.T) {
	sc := &scopeRec{by: map[string]InventoryFacts{pcObj: known(pcNC, true)}}
	r, op := preauthRunner(t, sc, &authzFake{}, nil)
	if _, err := r.preauthScope(context.Background(), op, userD, []AddressedRef{ref(pcObj, "22222222-aaaa-4aaa-8aaa-aaaaaaaaaaaa", false)}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("caller NC differing from the inventory's: %v", err)
	}
}

func TestPreauthRefusalsAreUniformNotFound(t *testing.T) {
	deny := &authzFake{deny: map[authority.PrincipalID]bool{"alice": true}}
	cases := map[string]struct {
		inv InventoryFacts
		az  *authzFake
	}{
		"unknown object":      {InventoryFacts{}, &authzFake{}},
		"ancestry incomplete": {known(pcNC, false), &authzFake{}},
		"out of scope":        {known(pcNC, true), deny},
		"no naming context":   {known("", true), &authzFake{}},
	}
	for name, c := range cases {
		r, op := preauthRunner(t, &scopeRec{by: map[string]InventoryFacts{pcObj: c.inv}}, c.az, nil)
		if _, err := r.preauthScope(context.Background(), op, userD, []AddressedRef{ref(pcObj, "", false)}); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: %v, want ErrNotFound", name, err)
		}
	}
}

func TestPreauthAlsoAuthorizedNeedsOnlyKnown(t *testing.T) {
	deny := &authzFake{deny: map[authority.PrincipalID]bool{"alice": true}}
	sc := &scopeRec{by: map[string]InventoryFacts{pcPar: known(pcNC, false)}}
	r, op := preauthRunner(t, sc, deny, nil)
	rs, err := r.preauthScope(context.Background(), op, userD, []AddressedRef{ref(pcPar, "", true)})
	if err != nil || rs[0].NC != pcNC {
		t.Fatalf("a known also-authorised object: %+v %v", rs, err)
	}
}

func TestPreauthNcFromInventoryOrRecordedRef(t *testing.T) {
	rec := &DirectoryRef{NC: pcNC, Class: "user", Kind: "create", RecordedAt: time.Now()}
	r, op := preauthRunner(t, &scopeRec{by: map[string]InventoryFacts{}}, &authzFake{}, rec)
	rs, err := r.preauthScope(context.Background(), op, userD, []AddressedRef{ref(pcObj, "", false)})
	if err != nil || rs[0].Source != SourceRecorded || rs[0].NC != pcNC {
		t.Fatalf("recorded ref = %+v, %v", rs, err)
	}
	// a caller NC that differs from the recorded one is the same uniform not-found
	if _, err := r.preauthScope(context.Background(), op, userD, []AddressedRef{ref(pcObj, "22222222-aaaa-4aaa-8aaa-aaaaaaaaaaaa", false)}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("recorded NC mismatch: %v", err)
	}
}

// A recorded step target is verified live, on the pin, and a refusal there is the same not-found.
func TestPreauthRecordedRefReadOnPinnedDc(t *testing.T) {
	rs := []ResolvedRef{{AddressedRef: ref(pcObj, pcNC, false), Source: SourceRecorded, NC: pcNC}}
	var gotPins authority.Pins
	live := liveFn(func(pins authority.Pins, q authority.FactsQuery) (authority.Facts, error) {
		gotPins = pins
		if q.Target.NC != pcNC {
			t.Errorf("query = %+v", q)
		}
		return authority.Facts{Exists: true, AncestorsComplete: true}, nil
	})
	r := &Runner{cfg: Config{Facts: live, Authz: &authzFake{}}}
	pin := r.pinnedOf(userD, tenant.New(), authority.Pins{pcNC: "dc1"}, authority.DSAPins{pcNC: pinDSAa}, false)
	op := opForPreauth(tenant.New(), authority.Chain{Requester: authority.Principal{ID: "alice", Kind: authority.Human}}, "x")
	if err := r.preauthLive(context.Background(), op, userD, pin, rs); err != nil || gotPins[pcNC] != "dc1" {
		t.Fatalf("preauthLive = %v pins=%v", err, gotPins)
	}
	r.cfg.Authz = &authzFake{deny: map[authority.PrincipalID]bool{"alice": true}}
	if err := r.preauthLive(context.Background(), op, userD, pin, rs); !errors.Is(err, ErrNotFound) {
		t.Fatalf("refused live: %v", err)
	}
	r.cfg.Authz = &authzFake{}
	r.cfg.Facts = liveFn(func(authority.Pins, authority.FactsQuery) (authority.Facts, error) {
		return authority.Facts{}, errors.New("down")
	})
	pin = r.pinnedOf(userD, tenant.New(), authority.Pins{pcNC: "dc1"}, authority.DSAPins{pcNC: pinDSAa}, false)
	if err := r.preauthLive(context.Background(), op, userD, pin, rs); !errors.Is(err, ErrDirectoryUnavailable) {
		t.Fatalf("read error: %v", err)
	}
}

type liveFn func(authority.Pins, authority.FactsQuery) (authority.Facts, error)

func (f liveFn) Facts(_ context.Context, p authority.Pins, q authority.FactsQuery) (authority.Facts, error) {
	return f(p, q)
}

func TestPinNeedsOfOnePerConnectionAndNc(t *testing.T) {
	rs := []ResolvedRef{{AddressedRef: ref(pcObj, "", false), NC: pcNC}, {AddressedRef: ref(pcPar, "", true), NC: pcNC}}
	if got := pinNeedsOf(userD, rs); len(got) != 1 || got[0].NC != pcNC || got[0].Connection != pcConn {
		t.Fatalf("needs = %+v", got)
	}
	if got := pinNeedsOf(Descriptor{Target: TargetEntra}, rs); got != nil {
		t.Fatalf("an Entra operation pins nothing: %+v", got)
	}
}

// ---- registry refusals ----

type bareDirAction struct{}

func (bareDirAction) Describe() Descriptor {
	return Descriptor{ID: "ad.bare.set", Version: 1, Permission: "p", ScopeClass: authz.ScopeTenant, Input: "#/x", Target: TargetAD, Reversibility: Reversible, AuditKind: "k"}
}
func (bareDirAction) Plan(context.Context, PlanContext, Input) ([]StepPlan, error) { return nil, nil }
func (bareDirAction) Apply(context.Context, step.Step, StepPlan) (Outcome, error) {
	return Outcome{}, nil
}
func (bareDirAction) Verify(context.Context, step.Step, StepPlan, Outcome) (Verdict, error) {
	return Verdict{}, nil
}
func (bareDirAction) Inverse(StepPlan, Outcome) (Input, error) { return nil, ErrIrreversible }
func (bareDirAction) Observe(context.Context, authority.Pins, StepPlan, time.Time) (Observation, error) {
	return ObservedBefore, nil
}

func TestNewRegistryRefusesDirectoryActionWithoutAddresser(t *testing.T) {
	if _, err := NewRegistry(bareDirAction{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("registry accepted a directory action with no Addresser: %v", err)
	}
}

func dirTyped(addr func(in) []AddressedRef, noRefs bool) Typed[in, payload, out] {
	return Typed[in, payload, out]{
		Descriptor: Descriptor{ID: "ad.thing.set", Version: 1, Permission: "p", ScopeClass: authz.ScopeTenant, Input: "#/x", Target: TargetAD, Reversibility: Reversible, AuditKind: "k"},
		Addressed:  addr, NoRefs: noRefs,
		Plan:  func(context.Context, PlanContext, in) ([]TypedStep[payload], error) { return nil, nil },
		Apply: func(context.Context, step.Step, TypedStep[payload]) (out, error) { return out{}, nil },
		Verify: func(context.Context, step.Step, TypedStep[payload], out) (Verdict, error) {
			return Verdict{OK: true}, nil
		},
		Inverse: func(TypedStep[payload], out) (in, error) { return in{}, nil },
		Observe: func(context.Context, authority.Pins, TypedStep[payload], time.Time) (Observation, error) {
			return ObservedBefore, nil
		},
	}
}

func TestDirectoryActionWithoutAddresserRefused(t *testing.T) {
	if _, err := Define(dirTyped(nil, false)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Define accepted a directory action with no Addressed: %v", err)
	}
	if _, err := Define(dirTyped(func(in) []AddressedRef { return nil }, true)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Define accepted both Addressed and NoRefs: %v", err)
	}
}

func TestNoRefsOnlyFromAddressedNoneJson(t *testing.T) {
	a, err := Define(dirTyped(nil, true))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewRegistry(a); !errors.Is(err, ErrInvalid) {
		t.Fatalf("registry accepted NoRefs for an id not in addressed-none.json: %v", err)
	}
}

func TestDefinedAddressedRefusesBulkSlice(t *testing.T) {
	a, err := Define(dirTyped(func(in) []AddressedRef { return []AddressedRef{ref(pcObj, pcNC, false)} }, false))
	if err != nil {
		t.Fatal(err)
	}
	ad := a.(Addresser)
	if got, err := ad.Addressed(context.Background(), Input(`{"Name":"x"}`), nil, 0, 1); err != nil || len(got) != 1 || len(got[0].Refs) != 1 {
		t.Fatalf("addressed = %+v, %v", got, err)
	}
	if _, err := ad.Addressed(context.Background(), Input(`{"Name":"x"}`), nil, 1, 5); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a bulk slice of a single action: %v", err)
	}
	if _, err := ad.Addressed(context.Background(), Input(`{"Nope":1}`), nil, 0, 1); !errors.Is(err, ErrInvalid) {
		t.Fatalf("an unknown member in the input: %v", err)
	}
}

// An Action that names no object and did not declare NoRefs is a defect, refused as ErrInvalid.
func TestAddressedZeroRefsWithoutNoRefsRefused(t *testing.T) {
	a, err := Define(dirTyped(func(in) []AddressedRef { return nil }, false))
	if err != nil {
		t.Fatal(err)
	}
	r := &Runner{}
	if _, err := r.addressedRefs(context.Background(), a, Input(`{"Name":"x"}`)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("zero refs without NoRefs: %v, want ErrInvalid", err)
	}
	n, err := Define(dirTyped(nil, true))
	if err != nil {
		t.Fatal(err)
	}
	if refs, err := r.addressedRefs(context.Background(), n, Input(`{"Name":"x"}`)); err != nil || len(refs) != 0 {
		t.Fatalf("a declared NoRefs action: %v, %v", refs, err)
	}
}

// The naming context compare is case-insensitive: an upper-case caller GUID is no spurious 404.
func TestPreauthNcCompareIsCaseInsensitive(t *testing.T) {
	r, op := preauthRunner(t, &scopeRec{by: map[string]InventoryFacts{pcObj: known(pcNC, true)}}, &authzFake{}, nil)
	upper := authority.NamingContextID(strings.ToUpper(string(pcNC)))
	if _, err := r.preauthScope(context.Background(), op, userD, []AddressedRef{ref(pcObj, upper, false)}); err != nil {
		t.Fatalf("upper-case NC: %v", err)
	}
}

// txFlagDB marks whether a tenant transaction is open, so a test can see where the authorizer ran.
type txFlagDB struct {
	recDB
	open *atomic.Bool
}

func (d txFlagDB) WithTenant(ctx context.Context, tn tenant.ID, fn func(context.Context, store.Tx) error) error {
	d.open.Store(true)
	defer d.open.Store(false)
	return d.recDB.WithTenant(ctx, tn, fn)
}

// openCheckAuthz fails when it runs while a tenant transaction is open, and answers err.
type openCheckAuthz struct {
	authzFake
	open *atomic.Bool
	err  error
	t    *testing.T
}

func (a *openCheckAuthz) Authorize(ctx context.Context, c authority.Chain, p authz.Permission, tr authority.TargetRef, f authority.Facts) error {
	if a.open.Load() {
		a.t.Error("the authorizer ran inside the tenant transaction")
	}
	return a.err
}

// recheck runs after the transaction is closed, and an authorizer error that is no denial is a 503, not a
// not-found that would make an outage look like a missing object.
func TestPreauthAuthorizerOutsideTxAndInfraErrorIs503(t *testing.T) {
	for name, c := range map[string]struct {
		err  error
		want error
	}{
		"allowed":  {nil, nil},
		"denied":   {fmt.Errorf("%w: no", authority.ErrDenied), ErrNotFound},
		"pool out": {errors.New("acquire timeout"), ErrDirectoryUnavailable},
	} {
		var open atomic.Bool
		az := &openCheckAuthz{open: &open, err: c.err, t: t}
		r, op := preauthRunner(t, &scopeRec{by: map[string]InventoryFacts{pcObj: known(pcNC, true)}}, &authzFake{}, nil)
		r.cfg.Authz, r.cfg.DB = az, txFlagDB{recDB: r.cfg.DB.(recDB), open: &open}
		_, err := r.preauthScope(context.Background(), op, userD, []AddressedRef{ref(pcObj, "", false)})
		switch {
		case c.want == nil && err != nil:
			t.Errorf("%s: %v", name, err)
		case c.want != nil && !errors.Is(err, c.want):
			t.Errorf("%s: %v, want %v", name, err, c.want)
		case c.want == ErrDirectoryUnavailable && errors.Is(err, ErrNotFound):
			t.Errorf("%s: an outage answered not-found", name)
		}
	}
}

// A refusal is a *preauthRefusal carrying only the ref as submitted, whatever the cause.
func TestPreauthRefusalCarriesOnlySubmittedRef(t *testing.T) {
	r, op := preauthRunner(t, &scopeRec{by: map[string]InventoryFacts{pcObj: known(pcNC, false)}}, &authzFake{}, nil)
	_, err := r.preauthScope(context.Background(), op, userD, []AddressedRef{ref(pcObj, "", false)})
	var pr *preauthRefusal
	if !errors.As(err, &pr) || pr.Ref.GUID != pcObj || pr.Ref.NC != "" || pr.Ref.Class != "" || err.Error() != ErrNotFound.Error() {
		t.Fatalf("refusal = %#v / %v", pr, err)
	}
}

// The requester moved the object after the inventory last saw it: the recorded ref decides, live, in both
// directions. An inventory row newer than the ref keeps deciding.
func TestPreauthRecordedRefNewerThanInventoryWins(t *testing.T) {
	now := time.Now()
	deny := &authzFake{deny: map[authority.PrincipalID]bool{"alice": true}}
	move := func(at time.Time) *DirectoryRef {
		return &DirectoryRef{NC: pcNC, Class: "user", Kind: "move", RecordedAt: at}
	}
	seen := func(complete bool) *scopeRec {
		f := known(pcNC, complete)
		f.ObservedAt = now
		return &scopeRec{by: map[string]InventoryFacts{pcObj: f}}
	}
	// moved into scope: the stale row would refuse (deny), the ref defers the decision to the live read
	r, op := preauthRunner(t, seen(true), deny, move(now.Add(time.Minute)))
	rs, err := r.preauthScope(context.Background(), op, userD, []AddressedRef{ref(pcObj, "", false)})
	if err != nil || len(rs) != 1 || rs[0].Source != SourceRecorded {
		t.Fatalf("newer move = %+v, %v", rs, err)
	}
	// moved out of scope: the stale row would allow, the ref still sends it to the live read
	r, op = preauthRunner(t, seen(true), &authzFake{}, move(now.Add(time.Minute)))
	rs, err = r.preauthScope(context.Background(), op, userD, []AddressedRef{ref(pcObj, "", false)})
	if err != nil || len(rs) != 1 || rs[0].Source != SourceRecorded {
		t.Fatalf("newer move out = %+v, %v", rs, err)
	}
	// the inventory has seen the object since the move: it decides
	r, op = preauthRunner(t, seen(true), deny, move(now.Add(-time.Minute)))
	if _, err := r.preauthScope(context.Background(), op, userD, []AddressedRef{ref(pcObj, "", false)}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("older move must not override the inventory: %v", err)
	}
}

// factsSpy keeps the facts the authorizer was asked to decide over.
type factsSpy struct {
	*authzFake
	seen *authority.Facts
}

func (s factsSpy) Authorize(ctx context.Context, c authority.Chain, p authz.Permission, t authority.TargetRef, f authority.Facts) error {
	*s.seen = f
	return s.authzFake.Authorize(ctx, c, p, t, f)
}

// A restore target is decided on its last known parent and that parent's chain; everything the inventory
// cannot prove is the uniform not-found, a recorded ref included.
func TestPreauthRestoreTargetDecidedOnLastKnownParent(t *testing.T) {
	restore := []AddressedRef{{Ref: ref(pcObj, "", false).Ref, Deleted: true}}
	gone := func(parentComplete bool) InventoryFacts {
		return InventoryFacts{Found: true, NC: pcNC, Deleted: true,
			LastKnown: authority.Facts{Exists: true, Ancestors: []string{pcPar}, AncestorsComplete: parentComplete}}
	}
	var seen authority.Facts
	r, op := preauthRunner(t, &scopeRec{by: map[string]InventoryFacts{pcObj: gone(true)}}, &authzFake{}, nil)
	r.cfg.Authz = factsSpy{&authzFake{}, &seen}
	rs, err := r.preauthScope(context.Background(), op, userD, restore)
	if err != nil || len(rs) != 1 || rs[0].NC != pcNC || len(seen.Ancestors) != 1 || seen.Ancestors[0] != pcPar {
		t.Fatalf("restore under a known parent = %+v, %v, facts %+v", rs, err, seen)
	}
	deny := &authzFake{deny: map[authority.PrincipalID]bool{"alice": true}}
	rec := &DirectoryRef{NC: pcNC, Class: "user", Kind: "create", RecordedAt: time.Now()}
	for name, c := range map[string]struct {
		inv InventoryFacts
		az  *authzFake
		rec *DirectoryRef
	}{
		"parent out of scope":          {gone(true), deny, nil},
		"parent chain incomplete":      {gone(false), &authzFake{}, nil},
		"parent chain incomplete, ref": {gone(false), &authzFake{}, rec},
		"unknown object":               {InventoryFacts{}, &authzFake{}, nil},
		"unknown object, recorded ref": {InventoryFacts{}, &authzFake{}, rec},
		"recycled row":                 {InventoryFacts{Found: true, NC: pcNC}, &authzFake{}, nil},
	} {
		r, op := preauthRunner(t, &scopeRec{by: map[string]InventoryFacts{pcObj: c.inv}}, c.az, c.rec)
		if _, err := r.preauthScope(context.Background(), op, userD, restore); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: %v, want ErrNotFound", name, err)
		}
	}
	// the deletion the inventory has not seen yet: the live row's own chain is the last known one
	r, op = preauthRunner(t, &scopeRec{by: map[string]InventoryFacts{pcObj: known(pcNC, true)}}, &authzFake{}, nil)
	if _, err := r.preauthScope(context.Background(), op, userD, restore); err != nil {
		t.Fatalf("stale live row: %v", err)
	}
	// a non-restore ref never reads LastKnown
	r, op = preauthRunner(t, &scopeRec{by: map[string]InventoryFacts{pcObj: gone(true)}}, &authzFake{}, nil)
	if _, err := r.preauthScope(context.Background(), op, userD, []AddressedRef{ref(pcObj, "", false)}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a deleted row decided a non-restore ref: %v", err)
	}
}
