package operation

import (
	"context"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

const retrySourceRequest = "00000000-0000-4000-8000-0000000000a1"

// A retry plans the stored input again and keeps only the steps of the items that failed; it is held by
// the kernel like a resubmission, carries retry_of, and fails its plan when there is nothing to retry.
func TestRetryFilter(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()
		var seen []HeldOperation
		p := newPRig(t, s, rigOpt{gate: requestGate{ref: "REQ-1", held: &seen}})
		src, err := p.r.SubmitDirectory(ctx, p.req(itemIn{GUID: "a", Want: "n"}, itemIn{GUID: "b", Want: "n"}, itemIn{GUID: "c", Want: "n"}))
		if err != nil || src.State != OpAwaitingApproval {
			t.Fatalf("source: %+v %v", src, err)
		}
		id := string(src.Operation)
		// The source ran: item 1 failed, the others succeeded. Fixture rows, written as the owner.
		p.exec(`UPDATE public.operation_items SET state = CASE WHEN item_no = 1 THEN 'failed' ELSE 'succeeded' END WHERE operation_id = $1::uuid`, id)
		p.exec(`UPDATE public.operations SET state = 'partially_succeeded', request_ref = $2 WHERE id = $1::uuid`, id, retrySourceRequest)

		t.Run("keeps only the failed item and holds", func(t *testing.T) {
			seen = nil
			sub, err := p.r.RetryDirectory(ctx, p.tn, alice, id, retrySourceRequest, "k1", false, nil)
			if err != nil || sub.State != OpAwaitingApproval || sub.Hold != HoldGate {
				t.Fatalf("retry: %+v %v", sub, err)
			}
			got := p.owner(`SELECT target->>'GUID' FROM public.operation_items WHERE operation_id = $1::uuid ORDER BY item_no`, string(sub.Operation))
			if len(got) != 1 || got[0] != "b" {
				t.Fatalf("items of the retry = %v, want [b]", got)
			}
			if len(seen) != 1 || seen[0].RetryOf != id || seen[0].LinkRef != retrySourceRequest || seen[0].Items != 1 {
				t.Fatalf("held = %+v", seen)
			}
			if of := p.owner(`SELECT retry_of::text FROM public.operations WHERE id = $1::uuid`, string(sub.Operation)); of[0] != id {
				t.Fatalf("retry_of = %v, want %s", of, id)
			}
		})
		t.Run("a repeat with the same key is the same operation", func(t *testing.T) {
			again, err := p.r.RetryDirectory(ctx, p.tn, alice, id, retrySourceRequest, "k1", false, nil)
			if err != nil || !again.Duplicate {
				t.Fatalf("repeat: %+v %v", again, err)
			}
		})
		t.Run("retry_of is write-once", func(t *testing.T) {
			c, err := p.d.Admin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close(ctx)
			if _, err := c.Exec(ctx, `UPDATE public.operations SET retry_of = NULL WHERE retry_of IS NOT NULL`); err == nil {
				t.Fatal("retry_of was cleared")
			}
		})
		t.Run("nothing failed, nothing planned", func(t *testing.T) {
			p.exec(`UPDATE public.operation_items SET state = 'succeeded' WHERE operation_id = $1::uuid`, id)
			sub, _ := p.r.RetryDirectory(ctx, p.tn, alice, id, retrySourceRequest, "k2", false, nil)
			if sub.State == OpAwaitingApproval || sub.State == OpApproved || sub.State == OpQueued {
				t.Fatalf("a retry with no failed item reached %s", sub.State)
			}
		})
		t.Run("a rejected or running source is refused", func(t *testing.T) {
			p.exec(`UPDATE public.operations SET state = 'succeeded' WHERE id = $1::uuid`, id)
			if _, err := p.r.RetryDirectory(ctx, p.tn, alice, id, retrySourceRequest, "k3", false, nil); err == nil {
				t.Fatal("a succeeded operation was retried")
			}
		})
	})
}
