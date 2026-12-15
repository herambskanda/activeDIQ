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
	"github.com/skenzeriq/activediq/internal/platform/tenant"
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
			if _, err := bootstrapTenant(ctx, config.Config{InstanceID: "node-1"}, db, ch, kek, jobs.NewRegistry(), nil); err != nil {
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
		if _, err := bootstrapTenant(ctx, config.Config{InstanceID: "node-1"}, r.db, r.ch, r.kek, jobs.NewRegistry(), nil); err != nil {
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

// boot runs the tenant bootstrap of a server start on r and returns the platform checkpointer over the real
// installation key and auditor, with the fingerprint of the chain's checkpoint key.
func (r *platformRig) boot(ctx context.Context) (tenant.ID, *audit.PlatformCheckpointer, string) {
	r.t.Helper()
	tid, err := bootstrapTenant(ctx, config.Config{InstanceID: "node-1"}, r.db, r.ch, r.kek, jobs.NewRegistry(), nil)
	if err != nil {
		r.t.Fatal(err)
	}
	pc, err := newPlatformCheckpointer(r.db, r.ch, r.kek)
	if err != nil {
		r.t.Fatal(err)
	}
	fingerprint, err := pc.InitPlatform(ctx, r.db)
	if err != nil {
		r.t.Fatal(err)
	}
	return tid, pc, fingerprint
}

// platformEvent appends one ordinary event to the platform chain.
func (r *platformRig) platformEvent(ctx context.Context, tid tenant.ID, id string) {
	r.t.Helper()
	if err := r.db.WithTenant(ctx, tid, func(ctx context.Context, tx store.Tx) error {
		return r.ch.AppendPlatform(ctx, tx, audit.Event{ID: id, Kind: "test.platform", At: time.Now(),
			Actor:     authority.Chain{Requester: authority.Principal{ID: "system", Kind: authority.System}},
			Component: "server", Outcome: audit.Success})
	}); err != nil {
		r.t.Fatal(err)
	}
}

// The scheduled Sign on a real worker: a new platform event is signed once, and an idle chain gets no
// further checkpoint or event although every signature opens the installation key, which is recorded.
func TestPlatformCheckpointCadenceSettles(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		r := newPlatformRig(t, s, 0)
		tid, pc, _ := r.boot(ctx)

		jreg := jobs.NewRegistry()
		ks := keys.NewStore(r.kek)
		// Tiny thresholds: every tick is due, so only the skip rule can keep an idle chain still.
		if _, err := audit.RegisterJobs(audit.JobsConfig{DB: r.db, Checkpointer: audit.NewCheckpointer(r.ch, ks.KeySource()),
			Platform: pc, Registry: jreg, Holder: "node-1", CheckpointTick: 200 * time.Millisecond, CheckpointMaxAge: time.Millisecond}); err != nil {
			t.Fatal(err)
		}
		w, err := jobs.NewWorker(r.db, jreg, jobs.WorkerConfig{Holder: "node-1", PollMin: 10 * time.Millisecond, PollMax: 20 * time.Millisecond})
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- w.Run(ctx) }()
		defer func() { cancel(); <-done }()

		// settles waits for the chain to reach want checkpoints, then watches it for ten ticks.
		settles := func(want int) {
			t.Helper()
			deadline := time.Now().Add(15 * time.Second)
			for audittest.Count(t, r.d).Checkpoints < want {
				if time.Now().After(deadline) {
					t.Fatalf("checkpoints = %d, want %d: the job did not sign", audittest.Count(t, r.d).Checkpoints, want)
				}
				time.Sleep(50 * time.Millisecond)
			}
			before := audittest.Count(t, r.d)
			time.Sleep(2 * time.Second) // absence is what is asserted: there is no condition to wait for
			if after := audittest.Count(t, r.d); after != before || after.Checkpoints != want {
				t.Fatalf("idle chain moved: %+v then %+v, want %d checkpoints", before, after, want)
			}
		}
		settles(1)
		r.platformEvent(ctx, tid, "test.cadence")
		settles(2)
		if n := audittest.Unsigned(t, r.d, "test.platform"); n != 0 {
			t.Errorf("unsigned new events = %d, want 0", n)
		}
	})
}

// An export of the platform chain over the real installation key verifies offline with the pinned
// fingerprint and nothing unsigned (the engine cmd/auditverify runs), and carries no attribute values.
func TestPlatformExportEndsAtItsCheckpoint(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()
		r := newPlatformRig(t, s, 0)
		tid, pc, fingerprint := r.boot(ctx)
		if _, _, err := pc.Sign(ctx, r.db); err != nil {
			t.Fatal(err)
		}
		// An export right after a new event contains it: export does not wait for the cadence to be due.
		r.platformEvent(ctx, tid, "test.fresh")

		operator := authority.Chain{Requester: authority.Principal{ID: "system", Kind: authority.System}}
		export := func(from uint64) (chain.Bundle, map[string]bool) {
			t.Helper()
			b, err := pc.ExportPlatform(ctx, r.db, operator, from, 0)
			if err != nil {
				t.Fatal(err)
			}
			if res := chain.Verify(b, chain.Options{Pinned: []string{fingerprint}}); res.Status != chain.OK || res.TailUnsigned != 0 {
				t.Fatalf("verify = %+v", res)
			}
			seen := map[string]bool{}
			for _, e := range b.Events {
				env, err := chain.ParseEnvelope(e.Envelope)
				if err != nil {
					t.Fatal(err)
				}
				if len(env.Changes) != 0 || len(env.Snapshots) != 0 {
					t.Errorf("event %s carries values", env.EventID)
				}
				seen[env.EventID], seen[env.Kind] = true, true
			}
			return b, seen
		}
		first, seen := export(0)
		if !seen["test.fresh"] {
			t.Error("the export does not hold the event appended just before it")
		}
		if _, err := pc.ExportPlatform(ctx, r.db, operator, first.ToSeq+100, 0); !errors.Is(err, audit.ErrExportRange) {
			t.Fatalf("from beyond the checkpoint: %v, want ErrExportRange", err)
		}
		if _, seen := export(0); !seen[string(audit.KindPlatformExported)] {
			t.Error("the next export does not hold the exported event")
		}
	})
}
