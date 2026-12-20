package operation

import (
	"context"
	"errors"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

// The first plan of a held operation tells the gate how many items it holds, and a resubmission is
// refused when the Request it names is not the one opened for the source operation.
func TestHeldItemsAndResubmitLinkMustMatch(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()
		var seen []HeldOperation
		p := newPRig(t, s, rigOpt{gate: requestGate{ref: "REQ-1", held: &seen}})
		sub, err := p.r.SubmitDirectory(ctx, p.req(itemIn{GUID: "a", Want: "n"}, itemIn{GUID: "b", Want: "n"}))
		if err != nil || sub.State != OpAwaitingApproval || len(seen) != 1 {
			t.Fatalf("%+v %v %+v", sub, err, seen)
		}
		if seen[0].Items != 2 {
			t.Fatalf("held items = %d, want 2", seen[0].Items)
		}
		id := string(sub.Operation)
		exp := Expiry{Operation: id, ExpireCall: ExpireCall{Reason: ExpireExpired, RequestRef: "REQ-1"}}
		if err := p.r.ExpireRequest(ctx, p.tn, exp); err != nil || p.opState(sub.Operation) != string(OpRejected) {
			t.Fatalf("reject: %v %s", err, p.opState(sub.Operation))
		}
		before := p.owner(`SELECT count(*)::text FROM public.operations`)[0]
		_, err = p.r.ResubmitDirectory(ctx, p.tn, alice, id, "REQ-OTHER", "", false, nil)
		if !errors.Is(err, ErrInvalid) {
			t.Fatalf("another operation's request: %v", err)
		}
		if after := p.owner(`SELECT count(*)::text FROM public.operations`)[0]; after != before {
			t.Fatalf("operations %s -> %s: a refused resubmission planned something", before, after)
		}
	})
}
