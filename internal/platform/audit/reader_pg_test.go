package audit_test

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/audit/chain"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
	"github.com/skenzeriq/activediq/internal/platform/tenant/tenanttest"
)

func (r *rig) readAfter(id tenant.ID, seq uint64, limit int) ([]chain.Envelope, uint64, error) {
	var out []chain.Envelope
	var head uint64
	err := r.db.WithTenant(context.Background(), id, func(ctx context.Context, tx store.Tx) error {
		var err error
		out, head, err = audit.Reader{}.ReadAfter(ctx, tx, id, seq, limit)
		return err
	})
	return out, head, err
}

func TestReaderReadsAfterASeqInOrderWithTheHead(t *testing.T) {
	each(t, func(t *testing.T, r *rig) {
		other := r.newTenant("B")
		r.append(r.id, "r1", "r2", "r3", "r4")
		r.append(other, "o1")
		all, head, err := r.readAfter(r.id, 0, audit.MaxReadBatch)
		if err != nil {
			t.Fatal(err)
		}
		if uint64(len(all)) != head || head < 5 {
			t.Fatalf("read %d events with head %d; want every event, head >= 5", len(all), head)
		}
		for i, e := range all {
			if e.Seq != uint64(i+1) || e.Tenant != mustUUID(r.id) {
				t.Fatalf("event %d: seq %d tenant %x; want seq %d of this tenant", i, e.Seq, e.Tenant, i+1)
			}
		}
		if last := all[len(all)-1]; last.EventID != "r4" || last.TargetGUID != "g-r4" {
			t.Errorf("last event = %q %q; want the decoded r4", last.EventID, last.TargetGUID)
		}
		// Paging: after seq 2, a page of 2, then the rest; head is the same and the pages join up.
		page, h2, err := r.readAfter(r.id, 2, 2)
		if err != nil || h2 != head || len(page) != 2 || page[0].Seq != 3 || page[1].Seq != 4 {
			t.Fatalf("page after 2 = %d events, head %d, err %v", len(page), h2, err)
		}
		none, h3, err := r.readAfter(r.id, head, 10)
		if err != nil || len(none) != 0 || h3 != head {
			t.Errorf("read after head = %d events, head %d, err %v; want none", len(none), h3, err)
		}
	})
}

func TestReaderRefusesABadLimitAndAHeadlessTenant(t *testing.T) {
	each(t, func(t *testing.T, r *rig) {
		for _, l := range []int{0, -1, audit.MaxReadBatch + 1} {
			if _, _, err := r.readAfter(r.id, 0, l); !errors.Is(err, audit.ErrBadLimit) {
				t.Errorf("limit %d = %v; want ErrBadLimit", l, err)
			}
		}
		headless := tenanttest.Seed(t, r.d.ExecOwner, "headless")
		if _, _, err := r.readAfter(headless, 0, 10); !errors.Is(err, audit.ErrNoHead) {
			t.Errorf("headless tenant = %v; want ErrNoHead", err)
		}
	})
}

func TestReaderCannotSeeAnotherTenantsEvents(t *testing.T) {
	each(t, func(t *testing.T, r *rig) {
		other := r.newTenant("B")
		r.append(other, "secret")
		// Tenant A's transaction asking for B's id sees no rows (row-level security), never B's events.
		err := r.db.WithTenant(context.Background(), r.id, func(ctx context.Context, tx store.Tx) error {
			evs, _, err := audit.Reader{}.ReadAfter(ctx, tx, other, 0, 100)
			if err == nil && len(evs) != 0 {
				return fmt.Errorf("read %d events of another tenant", len(evs))
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	})
}

func TestRecordedFindsAnEventIDInItsOwnTenantOnly(t *testing.T) {
	each(t, func(t *testing.T, r *rig) {
		other := r.newTenant("B")
		r.append(r.id, "known")
		check := func(id tenant.ID, ev string) bool {
			var got bool
			err := r.db.WithTenant(context.Background(), id, func(ctx context.Context, tx store.Tx) error {
				var err error
				got, err = audit.Recorded(ctx, tx, id, ev)
				return err
			})
			if err != nil {
				t.Fatal(err)
			}
			return got
		}
		if !check(r.id, "known") || check(r.id, "unknown") || check(other, "known") {
			t.Error("Recorded must be true only for an event ID in the asking tenant's chain")
		}
	})
}
