package operation

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

const (
	pinDSAa = "11111111-1111-4111-8111-111111111111"
	pinDSAb = "22222222-2222-4222-8222-222222222222"
)

// dcFake records every call; PinExact is optional (embedded in dcExactFake).
type dcFake struct {
	pinCalls, prefCalls int
	down                map[string]bool // DSA GUID -> not listed
}

func (p *dcFake) Pin(_ context.Context, _ string, _ authority.NamingContextID, _ string) (DCPin, error) {
	p.pinCalls++
	return DCPin{Host: "dc-a", DSAGUID: pinDSAa}, nil
}

func (p *dcFake) PinPreferring(_ context.Context, _ string, _ authority.NamingContextID, _ string, _ []string) (DCPin, error) {
	p.prefCalls++
	return DCPin{Host: "dc-site", DSAGUID: pinDSAb}, nil
}

type dcExactFake struct{ *dcFake }

func (e dcExactFake) PinExact(_ context.Context, _ string, _ authority.NamingContextID, dsa string) (DCPin, error) {
	if e.down[dsa] {
		return DCPin{}, errors.New("not listed")
	}
	return DCPin{Host: "dc-exact", DSAGUID: dsa}, nil
}

type siteListFake struct{ s []string }

func (s siteListFake) PreferredSites(context.Context, authority.Chain) ([]string, error) {
	return s.s, nil
}

func pinRunner(p Pinner, sites SiteHints) *Runner {
	return &Runner{cfg: Config{Pinner: p, Sites: sites}}
}

var adD = Descriptor{Target: TargetAD}

func TestFirstPinHonoursSitePreference(t *testing.T) {
	f := &dcFake{}
	got, err := pinRunner(f, siteListFake{[]string{"Berlin"}}).firstPin(context.Background(), tenant.New(), adD, authority.Chain{}, []PinNeed{{Connection: "c", NC: "nc"}})
	if err != nil || f.prefCalls != 1 || f.pinCalls != 0 || got.DSA("nc") != pinDSAb {
		t.Fatalf("pin = %v, %v, pref=%d pin=%d", got.DSA("nc"), err, f.prefCalls, f.pinCalls)
	}
	f2 := &dcFake{} // no sites: plain Pin
	if _, err := pinRunner(f2, siteListFake{}).firstPin(context.Background(), tenant.New(), adD, authority.Chain{}, []PinNeed{{Connection: "c", NC: "nc"}}); err != nil || f2.pinCalls != 1 {
		t.Fatalf("no-sites pin: %v calls=%d", err, f2.pinCalls)
	}
}

func TestFirstPinExactNeverFallsBack(t *testing.T) {
	f := &dcFake{down: map[string]bool{pinDSAa: true}}
	need := []PinNeed{{Connection: "c", NC: "nc", Exact: pinDSAa, Why: PinIfMatch}}
	_, err := pinRunner(dcExactFake{f}, nil).firstPin(context.Background(), tenant.New(), adD, authority.Chain{}, need)
	if !errors.Is(err, ErrPreconditionFailed) || f.pinCalls != 0 || f.prefCalls != 0 {
		t.Fatalf("If-Match: err=%v pin=%d pref=%d, want ErrPreconditionFailed and no fallback", err, f.pinCalls, f.prefCalls)
	}
	need[0].Why = PinUndo
	if _, err = pinRunner(dcExactFake{f}, nil).firstPin(context.Background(), tenant.New(), adD, authority.Chain{}, need); !errors.Is(err, ErrDirectoryUnavailable) || f.pinCalls != 0 {
		t.Fatalf("undo: err=%v pin=%d, want ErrDirectoryUnavailable and no fallback", err, f.pinCalls)
	}
	got, err := pinRunner(dcExactFake{&dcFake{}}, nil).firstPin(context.Background(), tenant.New(), adD, authority.Chain{}, []PinNeed{{Connection: "c", NC: "nc", Exact: pinDSAb, Why: PinUndo}})
	if err != nil || !got.Exact() || got.DSA("nc") != pinDSAb {
		t.Fatalf("exact pin = %+v, %v", got, err)
	}
}

func TestFirstPinPinnerWithoutExactIsRefused(t *testing.T) {
	_, err := pinRunner(&dcFake{}, nil).firstPin(context.Background(), tenant.New(), adD, authority.Chain{}, []PinNeed{{Connection: "c", NC: "nc", Exact: pinDSAa, Why: PinUndo}})
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("err = %v, want ErrInvalid", err)
	}
}

// evaluateItems takes a fixed Pinned and has no Pinner to call: a Pinner that panics is never reached, and a
// naming context the handle lacks is blocked no_pin.
func TestEvaluateItemsNeverMovesSeededPin(t *testing.T) {
	r, _ := newRunner(t, behaviour{verifyOK: true}, nil, ctxFacts{}, sink{})
	r.cfg.Pinner = panicDCPinner{}
	tn := tenant.New()
	pin := Pinned{port: ctxFacts{}, kind: kindAD, pins: authority.Pins{"nc-1": "dc1"}, dsas: authority.DSAPins{"nc-1": pinDSAa}, tenant: tn}
	steps := []StepPlan{
		{Target: authority.TargetRef{GUID: "g1", NC: "nc-1", Class: "user"}, Diff: []Change{{Attribute: "title"}}},
		{Target: authority.TargetRef{GUID: "g2", NC: "nc-2", Class: "user"}, Diff: []Change{{Attribute: "title"}}},
	}
	op := opRecord{Chain: authority.Chain{Requester: authority.Principal{ID: "a", Kind: authority.Human}}}
	items, pins, dsas, err := r.evaluateItems(context.Background(), tn, op, nil, Descriptor{Target: TargetAD, Permission: "p"}, steps, pin)
	if err != nil || items[0].blocked != "" || items[1].blocked != "no_pin" || pins["nc-1"] != "dc1" || dsas["nc-1"] != pinDSAa || len(pins) != 1 {
		t.Fatalf("items=%+v pins=%v dsas=%v err=%v", items, pins, dsas, err)
	}
}

type panicDCPinner struct{}

func (panicDCPinner) Pin(context.Context, string, authority.NamingContextID, string) (DCPin, error) {
	panic("evaluateItems called the Pinner")
}

func TestZeroPinnedRefusesEveryRead(t *testing.T) {
	if _, err := (Pinned{}).Facts(context.Background(), authority.FactsQuery{Target: authority.TargetRef{NC: "nc"}}); !errors.Is(err, ErrNoPin) {
		t.Fatalf("err = %v, want ErrNoPin", err)
	}
}

func TestWithOtherReplacesOnlyOneNCAndIsNotExact(t *testing.T) {
	p := Pinned{kind: kindAD, pins: authority.Pins{"a": "h1", "b": "h2"}, dsas: authority.DSAPins{"a": pinDSAa, "b": pinDSAb}, exact: true}
	q := p.withOther("a", DCPin{Host: "h3", DSAGUID: "g3"})
	if q.Host("a") != "h3" || q.DSA("a") != "g3" || q.Host("b") != "h2" || q.Exact() || p.Host("a") != "h1" || !p.Exact() {
		t.Fatalf("withOther = %+v, original %+v", q, p)
	}
}

func TestPlanCtxCarriesTenantPinsAndMarkerStepCtxDoesNot(t *testing.T) {
	tn := tenant.New()
	p := Pinned{kind: kindAD, pins: authority.Pins{"nc": "h"}, dsas: authority.DSAPins{"nc": pinDSAa}, tenant: tn}
	pc, sc := p.PlanCtx(context.Background()), p.StepCtx(context.Background())
	if got, _ := authority.TenantFrom(pc); got != tn.String() || authority.PinsFrom(pc)["nc"] != "h" || authority.DSAPinsFrom(pc)["nc"] != pinDSAa || !authority.PinRequiredFrom(pc) {
		t.Fatal("PlanCtx lacks tenant, pins, DSA pins or the marker")
	}
	if authority.PinRequiredFrom(sc) || authority.PinsFrom(sc)["nc"] != "h" {
		t.Fatal("StepCtx must carry the pins and no marker")
	}
}

// The Store run path builds storePinned: kind store, no pins, a nil Facts port is legitimate, and its
// StepCtx carries empty pins (P4c, R-STORE).
func TestOPinStoreRunExempt(t *testing.T) {
	tn := tenant.New()
	r := &Runner{cfg: Config{}}
	sp := r.storePinned(tn)
	got, err := sp.Facts(context.Background(), authority.FactsQuery{Target: authority.TargetRef{Connection: "c"}})
	if err != nil || got.Exists || sp.Exact() || len(sp.Pins()) != 0 {
		t.Fatalf("store handle: facts=%+v err=%v pins=%v", got, err, sp.Pins())
	}
	if c := sp.StepCtx(context.Background()); len(authority.PinsFrom(c)) != 0 || authority.PinRequiredFrom(c) {
		t.Fatal("the Store run ctx must carry no pins and no Plan marker")
	}
}

// A keyed submit, or one with a secret input, is refused when no key source is wired, before any
// transaction is opened (the idempotency fingerprint is keyed).
func TestKeyedSubmitWithoutKeysRefused(t *testing.T) {
	dir := Descriptor{ID: "objects.user.create", Version: 1, Permission: "p", ScopeClass: authz.ScopeTenant, Input: "i", Target: TargetAD, Reversibility: Reversible, AuditKind: "k"}
	a, err := Define(Typed[in, payload, out]{Descriptor: dir,
		Plan:  func(context.Context, PlanContext, in) ([]TypedStep[payload], error) { return nil, nil },
		Apply: func(context.Context, step.Step, TypedStep[payload]) (out, error) { return out{}, nil },
		Verify: func(context.Context, step.Step, TypedStep[payload], out) (Verdict, error) {
			return Verdict{OK: true}, nil
		},
		Inverse: func(TypedStep[payload], out) (in, error) { return in{}, nil },
		Addressed: func(in) []AddressedRef {
			return []AddressedRef{{Ref: authority.TargetRef{Connection: pcConn, GUID: pcObj, NC: pcNC}}}
		},
		Observe: func(context.Context, authority.Pins, TypedStep[payload], time.Time) (Observation, error) {
			return ObservedBefore, nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	reg, _ := NewRegistry(a)
	db := &fakeDB{}
	r, err := NewRunner(Config{SecretAttr: testSecretAttr, DB: db, Audit: sink{}, Authz: &authzFake{}, Registry: reg, Facts: ctxFacts{}})
	if err != nil {
		t.Fatal(err)
	}
	rq := req()
	rq.Action, rq.IdempotencyKey = "objects.user.create", "k-1"
	if _, err := r.SubmitDirectory(context.Background(), rq); !errors.Is(err, ErrInvalid) || db.txs != 0 {
		t.Fatalf("keyed submit without keys: err=%v txs=%d", err, db.txs)
	}
}
