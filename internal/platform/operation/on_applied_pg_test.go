package operation

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

// T-2591: the runner calls OnApplied once per applied directory step, in the transaction that records the
// step, with the diff's attribute NAMES only (no values) and the operation's requester.
func TestOnAppliedSeesTheAppliedStep(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		var mu sync.Mutex
		var got []AppliedStep
		inTx := true
		p := newPRig(t, s, rigOpt{onApplied: func(ctx context.Context, q store.Tx, a AppliedStep) error {
			mu.Lock()
			defer mu.Unlock()
			if q == nil {
				inTx = false
			}
			got = append(got, a)
			return nil
		}})
		p.dir.set("g1", "old")
		sub, err := p.r.SubmitDirectory(context.Background(), p.req(itemIn{GUID: "g1", Want: "secret-new-value"}, itemIn{GUID: "g2", Want: "x"}))
		if err != nil {
			t.Fatal(err)
		}
		p.runChunks(sub.Operation)
		if st := p.opState(sub.Operation); st != "succeeded" {
			t.Fatalf("operation = %s", st)
		}
		mu.Lock()
		defer mu.Unlock()
		if len(got) != 2 || !inTx {
			t.Fatalf("OnApplied calls = %d (in tx %v), want one per applied step", len(got), inTx)
		}
		for _, a := range got {
			if a.Operation != string(sub.Operation) || len(a.Attributes) != 1 || a.Attributes[0] != "title" || a.Kind != "ldap.modify" ||
				a.Requester.ID == "" || a.StartedAt.IsZero() || a.Target.GUID == "" || a.Tenant != p.tn {
				t.Errorf("AppliedStep = %+v", a)
			}
		}
	})
}

// A hook error fails the recording of the step (the same transaction), so the operation does not succeed.
func TestOnAppliedErrorFailsTheRecording(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		p := newPRig(t, s, rigOpt{onApplied: func(context.Context, store.Tx, AppliedStep) error { return context.DeadlineExceeded }})
		p.dir.set("g1", "old")
		sub, err := p.r.SubmitDirectory(context.Background(), p.req(itemIn{GUID: "g1", Want: "new"}))
		if err != nil {
			t.Fatal(err)
		}
		err = p.r.RunChunk(context.Background(), p.tn, p.r.txFor(p.tn), chunkArgs{Operation: string(sub.Operation), Phase: 0, Chunk: 0})
		if err == nil {
			t.Fatal("a failing hook must fail the recording of the step")
		}
		if got := p.stepRow(sub.Operation, 0); strings.HasPrefix(got, "applied") || strings.HasPrefix(got, "verified") {
			t.Fatalf("step = %s, must not be recorded as applied", got)
		}
	})
}
