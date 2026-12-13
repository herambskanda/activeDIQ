package server

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/compose/config"
	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/audit/audittest"
	"github.com/skenzeriq/activediq/internal/platform/audit/chain"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/keys"
	"github.com/skenzeriq/activediq/internal/platform/secret"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant/provision"
)

// ADR-0009 section 6: after the boot step of a fresh install, and again after a restart, the platform
// audit chain has a head, so a platform event commits.
func TestBootstrapInitialisesPlatformChain(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()
		d := s.NewMigratedDatabase(t)
		db, err := store.Open(ctx, store.Config{DSN: d.AppDSN()})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(db.Close)
		kek, err := keys.NewLocalProvider("test-kek", secret.FromBytes(bytes.Repeat([]byte{7}, 32)))
		if err != nil {
			t.Fatal(err)
		}
		ch := audit.NewChainer(db)
		for _, boot := range []string{"first", "second"} {
			if _, err := bootstrapTenant(ctx, config.Config{InstanceID: "node-1"}, db, ch, kek, jobs.NewRegistry()); err != nil {
				t.Fatalf("%s boot: %v", boot, err)
			}
			err := db.WithPlatform(ctx, "test: append to the platform chain", func(ctx context.Context, tx store.Tx) error {
				return ch.AppendPlatform(ctx, tx, audit.Event{ID: "test.after." + boot, Kind: audit.KindPlatformExported, At: time.Now(),
					Actor:     authority.Chain{Requester: authority.Principal{ID: "system", Kind: authority.System}},
					Component: "server", Outcome: audit.Success})
			})
			if err != nil {
				t.Fatalf("platform append after the %s boot: %v", boot, err)
			}
		}
		if got := audittest.Count(t, d); got.Heads != 1 || got.Keys != 1 {
			t.Errorf("after two boots: heads=%d keys=%d, want 1 and 1", got.Heads, got.Keys)
		}
		for _, kind := range []audit.Kind{audit.KindPlatformInited, audit.Kind(keys.ActionCreate)} {
			if n := audittest.Events(t, d, kind); n != 1 {
				t.Errorf("%s events after two boots = %d, want 1", kind, n)
			}
		}
	})
}

// AC1 of T-2180: an install that has its tenant but never had a platform head boots, and a platform
// Action's override (the tenant record and the platform record in one tenant transaction, as the operation
// runner writes them) then commits both.
func TestExistingInstallTakesAPlatformOverride(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()
		r := newPlatformRig(t, s, 0)
		ks := keys.NewStore(r.kek)
		res, err := provision.FirstRun(ctx, r.db, firstRunTenantName, ks.Provision, audit.NewCheckpointer(r.ch, ks.KeySource()).InitTenant)
		if err != nil {
			t.Fatal(err)
		}
		if got := audittest.Count(t, r.d); got.Heads != 0 {
			t.Fatalf("the old install already has %d platform heads", got.Heads)
		}
		if _, err := bootstrapTenant(ctx, config.Config{InstanceID: "node-1"}, r.db, r.ch, r.kek, jobs.NewRegistry()); err != nil {
			t.Fatal(err)
		}
		ev := audit.Event{ID: "test.override", Kind: audit.KindPlatformExported, At: time.Now(),
			Actor:     authority.Chain{Requester: authority.Principal{ID: "system", Kind: authority.System}},
			Component: "server", Outcome: audit.Success}
		if err := r.db.WithTenant(ctx, res.Tenant, func(ctx context.Context, tx store.Tx) error {
			if err := r.ch.Append(ctx, tx, ev); err != nil {
				return err
			}
			return r.ch.AppendPlatform(ctx, tx, ev)
		}); err != nil {
			t.Fatalf("override records: %v", err)
		}
	})
}

// A head left by a crash between the two steps is repaired; a chain that was signed or had a key and lost
// the key row stops the boot instead of getting a new signing key.
func TestInitPlatformRepairsOnlyAnUnusedChain(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()
		initialise := func(r *platformRig) (*audit.PlatformCheckpointer, error) {
			t.Helper()
			pc, err := newPlatformCheckpointer(r.db, r.ch, r.kek)
			if err != nil {
				t.Fatal(err)
			}
			_, err = pc.InitPlatform(ctx, r.db)
			return pc, err
		}

		crashed := newPlatformRig(t, s, 0)
		audittest.InsertHead(t, crashed.d)
		if _, err := initialise(crashed); err != nil {
			t.Fatalf("head-only database: %v", err)
		}
		if got := audittest.Count(t, crashed.d); got.Keys != 1 || audittest.Events(t, crashed.d, audit.KindPlatformInited) != 1 {
			t.Errorf("repaired chain = %+v", got)
		}

		introduced := newPlatformRig(t, s, 0)
		audittest.InsertHead(t, introduced.d)
		if err := introduced.db.WithPlatform(ctx, "test: a key event with no key row", func(ctx context.Context, tx store.Tx) error {
			return introduced.ch.AppendPlatform(ctx, tx, audit.Event{ID: "test.key", Kind: chain.KindKeyCreated, At: time.Now(),
				Actor:     authority.Chain{Requester: authority.Principal{ID: "system", Kind: authority.System}},
				Component: "audit", Outcome: audit.Success})
		}); err != nil {
			t.Fatal(err)
		}

		signed := newPlatformRig(t, s, 0)
		pc, err := initialise(signed)
		if err != nil {
			t.Fatal(err)
		}
		if _, recorded, err := pc.Sign(ctx, signed.db); err != nil || !recorded {
			t.Fatalf("sign: recorded=%v err=%v", recorded, err)
		}
		audittest.DropKeys(t, signed.d)

		for name, r := range map[string]*platformRig{"key event": introduced, "checkpoint": signed} {
			if _, err := initialise(r); !errors.Is(err, audit.ErrPlatformKeyLost) {
				t.Errorf("%s without a key row: %v, want ErrPlatformKeyLost", name, err)
			}
			if got := audittest.Count(t, r.d); got.Keys != 0 {
				t.Errorf("%s without a key row: a new key was made", name)
			}
		}
	})
}

// Two nodes booting at once make one key, and a pool of two is enough for one boot.
func TestInitPlatformConcurrentAndSmallPool(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		shared := newPlatformRig(t, s, 0)
		pc, err := newPlatformCheckpointer(shared.db, shared.ch, shared.kek)
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		got := make([]string, 2)
		for i := range got {
			wg.Go(func() {
				id, err := pc.InitPlatform(ctx, shared.db)
				if err != nil {
					t.Error(err)
				}
				got[i] = id
			})
		}
		wg.Wait()
		if c := audittest.Count(t, shared.d); got[0] != got[1] || c.Keys != 1 || audittest.Events(t, shared.d, audit.KindPlatformInited) != 1 {
			t.Errorf("two concurrent boots: keys %v, chain %+v", got, c)
		}

		small := newPlatformRig(t, s, 2)
		pc, err = newPlatformCheckpointer(small.db, small.ch, small.kek)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pc.InitPlatform(ctx, small.db); err != nil {
			t.Fatalf("pool of two: %v", err)
		}
	})
}
