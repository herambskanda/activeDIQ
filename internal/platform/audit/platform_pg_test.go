package audit_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/audit/chain"
	"github.com/skenzeriq/activediq/internal/platform/keys"
	"github.com/skenzeriq/activediq/internal/platform/store"
)

type fixedInstallKeys struct{}

func (fixedInstallKeys) DEK(context.Context, store.Tx, uint32, string) (keys.DEK, error) {
	return keys.DEKFromBytes(1, bytes.Repeat([]byte{7}, keys.DEKSize))
}

func (r *rig) platformSetup() *audit.PlatformCheckpointer {
	r.t.Helper()
	pc := audit.NewPlatformCheckpointer(r.ch, fixedInstallKeys{}, r.anchor)
	err := r.db.WithPlatform(context.Background(), "audit test: initialise the platform chain", func(ctx context.Context, tx store.Tx) error {
		return pc.InitPlatform(ctx, tx)
	})
	if err != nil {
		r.t.Fatal(err)
	}
	return pc
}

func pev(id string) audit.Event {
	e := ev(id)
	e.Changes = nil
	e.Details = []chain.Detail{{Key: "tenant", Value: "t"}}
	return e
}

func (r *rig) platformPin() chain.Options {
	r.t.Helper()
	ids, err := r.adminStrings(`SELECT key_id FROM platform_audit_checkpoint_key ORDER BY ordinal`)
	if err != nil {
		r.t.Fatal(err)
	}
	return chain.Options{Pinned: ids}
}

// Fitness item 8: one tenant transaction commits both the tenant record and the platform record, an
// aborted one neither, and the platform export verifies offline.
func TestPlatformActionWritesBothChainsInOneTransaction(t *testing.T) {
	each(t, func(t *testing.T, r *rig) {
		pc := r.platformSetup()
		ctx := context.Background()
		both := func(id string) func(context.Context, store.Tx) error {
			return func(ctx context.Context, tx store.Tx) error {
				if err := r.ch.Append(ctx, tx, ev(id)); err != nil {
					return err
				}
				return r.ch.AppendPlatform(ctx, tx, pev("platform:"+id))
			}
		}
		if err := r.db.WithTenant(ctx, r.id, both("override-1")); err != nil {
			t.Fatal(err)
		}
		boom := errors.New("abort")
		if err := r.db.WithTenant(ctx, r.id, func(ctx context.Context, tx store.Tx) error {
			if err := both("override-2")(ctx, tx); err != nil {
				return err
			}
			return boom
		}); !errors.Is(err, boom) {
			t.Fatal(err)
		}
		tenantIDs, _ := r.adminStrings(`SELECT event_id FROM audit_event WHERE tenant_id = $1::uuid AND event_id LIKE 'override-%'`, r.id.String())
		platIDs, _ := r.adminStrings(`SELECT event_id FROM platform_audit_event WHERE event_id LIKE 'platform:override-%'`)
		if len(tenantIDs) != 1 || tenantIDs[0] != "override-1" || len(platIDs) != 1 || platIDs[0] != "platform:override-1" {
			t.Fatalf("tenant=%v platform=%v", tenantIDs, platIDs)
		}
		b, err := pc.ExportPlatform(ctx, r.db, human, 0, 0)
		if err != nil && !errors.Is(err, audit.ErrAnchor) {
			t.Fatal(err)
		}
		if b.Tenant != audit.PlatformScopeID || len(b.Keys) != 1 || len(b.Events) < 3 {
			t.Fatalf("bundle: tenant=%s keys=%d events=%d", b.Tenant, len(b.Keys), len(b.Events))
		}
		if res := chain.Verify(b, r.platformPin()); res.Status != chain.OK {
			t.Fatalf("verify = %+v", res)
		}
		// The platform chain holds no personal value.
		for _, e := range b.Events {
			if bytes.Contains(e.Envelope, []byte("b@x")) {
				t.Fatal("a value reached the platform chain")
			}
		}
	})
}

// PS-7: deleting a platform record is detected by chain verification, and a tail rewrite by a DBA fails.
func TestTamperedPlatformChainFailsVerification(t *testing.T) {
	each(t, func(t *testing.T, r *rig) {
		pc := r.platformSetup()
		ctx := context.Background()
		for _, id := range []string{"a", "b", "c"} {
			if err := r.db.WithTenant(ctx, r.id, func(ctx context.Context, tx store.Tx) error { return r.ch.AppendPlatform(ctx, tx, pev(id)) }); err != nil {
				t.Fatal(err)
			}
		}
		if _, _, err := pc.Sign(ctx, r.db); err != nil && !errors.Is(err, audit.ErrAnchor) {
			t.Fatal(err)
		}
		if err := r.admin(`DELETE FROM platform_audit_event WHERE event_id = 'b'`); err != nil {
			t.Fatal(err)
		}
		b, err := pc.ExportPlatform(ctx, r.db, human, 0, 0)
		if err != nil && !errors.Is(err, audit.ErrAnchor) {
			t.Fatal(err)
		}
		if res := chain.Verify(b, r.platformPin()); res.Status != chain.Failed {
			t.Fatalf("a chain with a deleted record verified: %+v", res)
		}
	})
}

func TestPlatformChainGuards(t *testing.T) {
	each(t, func(t *testing.T, r *rig) {
		ctx := context.Background()
		// Appending before InitPlatform fails closed.
		err := r.db.WithTenant(ctx, r.id, func(ctx context.Context, tx store.Tx) error { return r.ch.AppendPlatform(ctx, tx, pev("early")) })
		if !errors.Is(err, audit.ErrNoPlatformHead) {
			t.Fatalf("append before init: %v", err)
		}
		pc := r.platformSetup()
		// Idempotent.
		if err := r.db.WithPlatform(ctx, "audit test: init twice", func(ctx context.Context, tx store.Tx) error { return pc.InitPlatform(ctx, tx) }); err != nil {
			t.Fatal(err)
		}
		if n, _ := r.adminStrings(`SELECT count(*)::text FROM platform_audit_checkpoint_key`); len(n) != 1 || n[0] != "1" {
			t.Fatalf("keys after a second init: %v", n)
		}
		// A platform event cannot carry attribute values.
		err = r.db.WithTenant(ctx, r.id, func(ctx context.Context, tx store.Tx) error { return r.ch.AppendPlatform(ctx, tx, ev("withvalues")) })
		if !errors.Is(err, audit.ErrPlatformChanges) {
			t.Fatalf("values on the platform chain: %v", err)
		}
		// The runtime role can neither rewrite nor delete the chain.
		for _, stmt := range []string{
			"UPDATE platform_audit_event SET kind = kind", "DELETE FROM platform_audit_event", "TRUNCATE platform_audit_event",
			"UPDATE platform_audit_checkpoint SET key_id = key_id", "DELETE FROM platform_audit_checkpoint",
			"UPDATE platform_audit_checkpoint_key SET key_id = key_id", "DELETE FROM platform_audit_checkpoint_key",
			"DELETE FROM platform_audit_head", "TRUNCATE platform_audit_head",
			"UPDATE platform_audit_head SET seq = 0, hash = hash",
		} {
			err := r.db.WithTenant(ctx, r.id, func(ctx context.Context, tx store.Tx) error {
				_, err := tx.Exec(ctx, stmt)
				return err
			})
			if st := store.SQLState(err); st != "42501" && st != "AD403" {
				t.Errorf("%q: err = %v (SQLSTATE %q)", stmt, err, st)
			}
		}
		// A second head, or a head with a forged hash, is refused.
		if err := r.admin(`INSERT INTO platform_audit_head (scope_id, seq, hash, at) VALUES ('a0d1f1a7-0000-4000-8000-000000000009', 0, '\x00', now())`); err == nil {
			t.Error("a second platform head was created")
		}
		_ = time.Now
	})
}
