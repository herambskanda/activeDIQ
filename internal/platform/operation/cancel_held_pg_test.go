package operation

import (
	"context"
	"errors"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

// CancelHeldTx cancels only a held operation, for its requester, with the caller's transaction.
func TestCancelHeldTx(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()
		cancel := func(p *prig, id string, actor authority.Chain, then error) error {
			return p.db.WithTenant(ctx, p.tn, func(ctx context.Context, tx store.Tx) error {
				if err := p.r.CancelHeldTx(ctx, tx, p.tn, actor, id); err != nil {
					return err
				}
				return then
			})
		}
		t.Run("held", func(t *testing.T) {
			var seen []HeldOperation
			p := newPRig(t, s, rigOpt{gate: requestGate{held: &seen, ref: "REQ-1"}})
			sub, err := p.r.SubmitDirectory(ctx, p.req(itemIn{GUID: "a", Want: "n"}))
			if err != nil || sub.State != OpAwaitingApproval {
				t.Fatalf("%+v %v", sub, err)
			}
			id := string(sub.Operation)
			if err := cancel(p, id, authority.Chain{Requester: bob}, nil); !errors.Is(err, ErrDenied) {
				t.Fatalf("stranger: %v", err)
			}
			rollback := errors.New("caller failed")
			if err := cancel(p, id, alice, rollback); !errors.Is(err, rollback) || p.opState(sub.Operation) != string(OpAwaitingApproval) {
				t.Fatalf("rollback: %v %s", err, p.opState(sub.Operation))
			}
			for range 2 {
				if err := cancel(p, id, alice, nil); err != nil || p.opState(sub.Operation) != string(OpCancelled) {
					t.Fatalf("cancel: %v %s", err, p.opState(sub.Operation))
				}
			}
		})
		t.Run("released", func(t *testing.T) {
			p := newPRig(t, s, rigOpt{})
			sub, err := p.r.SubmitDirectory(ctx, p.req(itemIn{GUID: "a", Want: "n"}))
			if err != nil || sub.State != OpQueued {
				t.Fatalf("%+v %v", sub, err)
			}
			if err := cancel(p, string(sub.Operation), alice, nil); !errors.Is(err, ErrConflict) || p.opState(sub.Operation) != string(OpQueued) {
				t.Fatalf("queued: %v %s", err, p.opState(sub.Operation))
			}
		})
	})
}
