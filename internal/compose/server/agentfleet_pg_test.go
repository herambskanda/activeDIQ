package server

import (
	"context"
	"errors"
	"log/slog"
	"testing"

	"github.com/skenzeriq/activediq/internal/compose/config"
	"github.com/skenzeriq/activediq/internal/platform/agentpolicy"
	"github.com/skenzeriq/activediq/internal/platform/agentpolicy/rotation"
	"github.com/skenzeriq/activediq/internal/platform/apihost"
	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/jobs/jobstest"
	"github.com/skenzeriq/activediq/internal/platform/keys"
	"github.com/skenzeriq/activediq/internal/platform/keys/keystest"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
	"github.com/skenzeriq/activediq/internal/platform/tenant/tenanttest"
)

type denyAll struct{}

func (denyAll) Allow(context.Context, apihost.Principal, string, string) (bool, error) {
	return false, nil
}
func (denyAll) Fresh(context.Context, apihost.Principal) (bool, error) { return false, nil }

type countingSink struct{ kinds []audit.Kind }

func (s *countingSink) Append(_ context.Context, _ store.Tx, ev audit.Event) error {
	s.kinds = append(s.kinds, ev.Kind)
	return ev.Validate()
}

func fleetRig(t *testing.T, s *storetest.Server) (*store.DB, *storetest.Database, tenant.ID, *keys.Store) {
	t.Helper()
	d := s.NewDatabase(t)
	d.Migrate(t)
	tid := tenanttest.Seed(t, d.ExecOwner, "A")
	db, err := store.Open(context.Background(), store.Config{DSN: d.AppDSN()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	return db, d, tid, keys.NewStore(keystest.New("kek-1"))
}

func queued(t *testing.T, d *storetest.Database, tid tenant.ID) string {
	t.Helper()
	n, err := jobstest.CountForTenant(func(sql string, args ...any) ([]string, error) {
		return (&throttleRig{d: d}).adminStrings(sql, args...)
	}, rotation.JobKeysetMaintenance, tid.String())
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// Acceptance: the first addc agent's GetKeyset creates the sealed key under the real tenant DEK and queues
// the daily job; a repeat changes nothing.
func TestAgentFleetFirstKeysetCreatesKeyUnderTenantDEKAndQueuesJob(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()
		db, d, tid, ks := fleetRig(t, s)
		if err := db.WithTenant(ctx, tid, func(ctx context.Context, tx store.Tx) error { return ks.Provision(ctx, tx, tid) }); err != nil {
			t.Fatal(err)
		}
		sink := &countingSink{}
		jreg := jobs.NewRegistry()
		af, err := buildAgentFleet(config.Config{Nodes: 1}, db, sink, ks.KeySource(), jreg, denyAll{}, denyAll{}, slog.Default())
		if err != nil {
			t.Fatal(err)
		}
		if af.Enroller == nil {
			t.Fatal("single node: the enroller must be composed")
		}
		if _, ok := jreg.Lookup(rotation.JobKeysetMaintenance); !ok {
			t.Fatal("the keyset maintenance kind is not registered on the worker's registry")
		}
		if got := queued(t, d, tid); got != "0" {
			t.Fatalf("jobs before the first call: %s", got)
		}
		first, err := af.Keyset(ctx, tid)
		if err != nil {
			t.Fatal(err)
		}
		if first.Seq != 1 {
			t.Fatalf("seq %d", first.Seq)
		}
		if got := queued(t, d, tid); got != "1" {
			t.Fatalf("jobs after the first call: %s", got)
		}
		again, err := af.Keyset(ctx, tid)
		if err != nil || again.Seq != 1 {
			t.Fatalf("repeat: seq %d err %v", again.Seq, err)
		}
		if got := queued(t, d, tid); got != "1" {
			t.Fatalf("a repeat queued another job: %s", got)
		}
		if len(sink.kinds) != 1 || sink.kinds[0] != "agentfleet.keyset.published" {
			t.Fatalf("audit kinds %v", sink.kinds)
		}
		// The published keyset anchors an agent verifier: the key was really created and signed.
		v, err := agentpolicy.NewVerifier(tid, agentpolicy.KindADDC)
		if err != nil {
			t.Fatal(err)
		}
		if err := v.Anchor(first); err != nil {
			t.Fatal(err)
		}
	})
}

// A tenant without its data key gets no policy key and no job: the source fails closed, nothing half-made.
func TestAgentFleetKeysetWithoutTenantKeyCreatesNothing(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()
		db, d, tid, ks := fleetRig(t, s)
		af, err := buildAgentFleet(config.Config{Nodes: 1}, db, &countingSink{}, ks.KeySource(), jobs.NewRegistry(), denyAll{}, denyAll{}, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, err = af.Keyset(ctx, tid)
		var ke *keys.Error
		if !errors.As(err, &ke) || ke.Code != keys.NoActiveKey {
			t.Fatalf("want NoActiveKey, got %v", err)
		}
		if got := queued(t, d, tid); got != "0" {
			t.Fatalf("jobs: %s", got)
		}
	})
}

func TestAgentFleetMultiNodeHasNoEnroller(t *testing.T) {
	af, err := buildAgentFleet(config.Config{Nodes: 2}, &store.DB{}, &countingSink{}, keys.NewStore(keystest.New("k")).KeySource(), jobs.NewRegistry(), denyAll{}, denyAll{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if af.Enroller != nil || af.Signer == nil || af.Rotation == nil {
		t.Fatalf("enroller %v signer %v rotation %v", af.Enroller, af.Signer, af.Rotation)
	}
}

func TestBuildAgentFleetRefusesMissingParts(t *testing.T) {
	ks := keys.NewStore(keystest.New("k")).KeySource()
	cases := map[string]func() error{
		"db": func() error {
			_, e := buildAgentFleet(config.Config{Nodes: 1}, nil, &countingSink{}, ks, jobs.NewRegistry(), denyAll{}, denyAll{}, nil)
			return e
		},
		"sink": func() error {
			_, e := buildAgentFleet(config.Config{Nodes: 1}, &store.DB{}, nil, ks, jobs.NewRegistry(), denyAll{}, denyAll{}, nil)
			return e
		},
		"reg": func() error {
			_, e := buildAgentFleet(config.Config{Nodes: 1}, &store.DB{}, &countingSink{}, ks, nil, denyAll{}, denyAll{}, nil)
			return e
		},
	}
	for name, f := range cases {
		if err := f(); !errors.Is(err, ErrNoFleetKeys) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
