package operation

// The Postgres half of O8.compat.single-action (see composite_compat_test.go): the same single-Action
// operation, submitted through the real SubmitDirectory and SubmitStore paths, stores what it stored
// before the composite plan. Values are taken from the unchanged code at 594af79d4.

import (
	"context"
	"errors"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

// compatStoredGolden is the stored form of the two-item "ad.user.set" operation below: the operation's
// plan_hash, and per item the plan column (jsonb text) and the step digest.
var compatStoredGolden = struct {
	PlanHash string
	Plan0    string
	Digest0  string
	Plan1    string
	Digest1  string
}{PlanHash: "69e1bce3c90da7f0c0d169eb3b14aba545c4c06e0bb10ffaa70e8f1100d481b8", Plan0: "{\"Diff\": [{\"After\": [\"new\"], \"Before\": [\"old\"], \"Secret\": false, \"Attribute\": \"title\"}], \"Kind\": \"ldap.modify\", \"Phase\": 0, \"Target\": {\"NC\": \"dc=example\", \"RDN\": \"\", \"GUID\": \"11111111-1111-4111-8111-111111111111\", \"Class\": \"user\", \"Parent\": \"\", \"Connection\": \"c1\"}, \"Payload\": \"eyJHVUlEIjoiMTExMTExMTEtMTExMS00MTExLTgxMTEtMTExMTExMTExMTExIiwiQmVmb3JlIjoib2xkIiwiV2FudCI6Im5ldyJ9\", \"Credential\": false, \"Preconditions\": [], \"Reversibility\": \"reversible\", \"ReversibilityReason\": \"\"}", Digest0: "15dfe73c91641d0f56a7c56659545250fd099d2125cbaa41ec36b5725212c679", Plan1: "{\"Diff\": [{\"After\": [\"x\"], \"Before\": [\"\"], \"Secret\": false, \"Attribute\": \"title\"}], \"Kind\": \"ldap.modify\", \"Phase\": 1, \"Target\": {\"NC\": \"dc=example\", \"RDN\": \"\", \"GUID\": \"22222222-2222-4222-8222-222222222222\", \"Class\": \"user\", \"Parent\": \"\", \"Connection\": \"c1\"}, \"Payload\": \"eyJHVUlEIjoiMjIyMjIyMjItMjIyMi00MjIyLTgyMjItMjIyMjIyMjIyMjIyIiwiQmVmb3JlIjoiIiwiV2FudCI6IngifQ==\", \"Credential\": false, \"Preconditions\": [], \"Reversibility\": \"reversible\", \"ReversibilityReason\": \"\"}", Digest1: "2f66c1963e2cda8f35eaa15a027172830a2fdd5585a1a7b9b7695c97a63ee6c7"}

func TestCompatStoredPlanThroughPostgres(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		p := newPRig(t, s, rigOpt{})
		p.dir.set("11111111-1111-4111-8111-111111111111", "old")
		sub, err := p.r.SubmitDirectory(context.Background(), p.req(
			itemIn{GUID: "11111111-1111-4111-8111-111111111111", Want: "new"},
			itemIn{GUID: "22222222-2222-4222-8222-222222222222", Want: "x", Phase: 1}))
		if err != nil {
			t.Fatal(err)
		}
		op := string(sub.Operation)
		got := struct{ PlanHash, Plan0, Digest0, Plan1, Digest1 string }{
			PlanHash: p.owner(`SELECT plan_hash FROM public.operations WHERE id = $1::uuid`, op)[0],
			Plan0:    p.owner(`SELECT plan::text FROM public.operation_steps WHERE operation_id = $1::uuid AND item_no = 0`, op)[0],
			Digest0:  p.owner(`SELECT encode(digest, 'hex') FROM public.operation_steps WHERE operation_id = $1::uuid AND item_no = 0`, op)[0],
			Plan1:    p.owner(`SELECT plan::text FROM public.operation_steps WHERE operation_id = $1::uuid AND item_no = 1`, op)[0],
			Digest1:  p.owner(`SELECT encode(digest, 'hex') FROM public.operation_steps WHERE operation_id = $1::uuid AND item_no = 1`, op)[0],
		}
		if got != compatStoredGolden {
			t.Errorf("stored single-Action plan changed.\ngot  %#v\nwant %#v", got, compatStoredGolden)
		}
	})
}

// Step-up at the approval (approve_store.go:77), identity fixture. The line today reads
// `d.StepUp || worst(steps) == Irreversible`: the static flag and the Irreversible class, nothing else.
// This test pins that answer for an Action whose StepUpWhen is nil and nothing more.
//
// KNOWN GAP, owned by M2b (B9), not by this slice: approve_store.go:77 ignores StepUpWhen, so an
// Action whose predicate says "step-up needed" is approved without one. That behaviour is wrong and is
// deliberately NOT pinned here: no case below sets StepUpWhen. When M2b's fix lands, this fixture is
// re-pinned to the fixed behaviour by the F0 rebase (plan M2c-F0 section 5).
func TestCompatApproveStoreStepUpIdentity(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, srv *storetest.Server) {
		s := newSRig(t, srv)
		ctx := context.Background()
		noStepUp := approver("dave")
		noStepUp.FreshStepUp = false
		for _, c := range []struct {
			name, action string
			needs        bool
		}{
			{"a StepUp Action", "thing.item.setstrict", true},
			{"an Irreversible Action", "thing.item.purge", true},
			{"a plain reversible Action", "thing.item.set", false},
		} {
			s.gate.set(holdGate{route: Route{Kind: RouteHold}})
			in := Input(`{"Name":"k-` + c.action + `","Value":"v","External":false}`)
			rq := Request{Tenant: s.tn, Actor: human("alice"), Action: ActionID(c.action), Input: in, Operation: newOpID(), FreshStepUp: true}
			h, err := s.r.SubmitStore(ctx, rq)
			if err != nil || !h.Held {
				t.Fatalf("%s: held: %+v %v", c.name, h, err)
			}
			s.gate.set(PermissionOnly{})
			_, err = s.r.ApproveStore(ctx, s.tn, string(h.Operation), h.PlanHash, noStepUp)
			if c.needs && !errors.Is(err, ErrStepUpRequired) {
				t.Errorf("%s: approved without a fresh step-up: %v", c.name, err)
			}
			if !c.needs && err != nil {
				t.Errorf("%s: refused although no step-up is needed: %v", c.name, err)
			}
			if c.needs { // the same approval with a fresh step-up goes through
				if _, err := s.r.ApproveStore(ctx, s.tn, string(h.Operation), h.PlanHash, approver("dave")); err != nil {
					t.Errorf("%s: approve with a fresh step-up: %v", c.name, err)
				}
			}
		}
	})
}
