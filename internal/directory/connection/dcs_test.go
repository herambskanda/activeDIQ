package connection_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

const (
	dcOne = "d0000000-0000-4000-8000-000000000001"
	dcTwo = "d0000000-0000-4000-8000-000000000002"
)

func TestDomainControllersAreRecordedUnderTenantRLS(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		ctx := context.Background()
		c, err := e.reg.Create(ctx, e.a, connection.New{Kind: connection.KindADForest, DisplayName: "corp", CredentialID: cred, Transport: connection.TransportLDAPS})
		if err != nil {
			t.Fatal(err)
		}
		t0 := time.Now().UTC().Truncate(time.Microsecond)
		if err := e.reg.RecordDomainControllers(ctx, e.a, c.ID, []connection.DCObservation{{DSAGUID: dcOne, Reachable: true}, {DSAGUID: dcTwo, Reachable: true}}, t0); err != nil {
			t.Fatal(err)
		}
		// Second cycle: dcTwo is unreachable (last_seen keeps its value), dcOne is still there.
		t1 := t0.Add(time.Hour)
		if err := e.reg.RecordDomainControllers(ctx, e.a, c.ID, []connection.DCObservation{{DSAGUID: dcOne, Reachable: true}, {DSAGUID: dcTwo, Reachable: false}}, t1); err != nil {
			t.Fatal(err)
		}
		got, err := e.reg.DomainControllers(ctx, e.a, c.ID)
		if err != nil || len(got) != 2 {
			t.Fatalf("got %v, %v", got, err)
		}
		if !got[0].Reachable || !got[0].LastSeen.Equal(t1) {
			t.Errorf("dcOne = %+v, want reachable, last_seen %s", got[0], t1)
		}
		if got[1].Reachable || got[1].LastSeen == nil || !got[1].LastSeen.Equal(t0) || !got[1].ObservedAt.Equal(t1) {
			t.Errorf("dcTwo = %+v, want unreachable, last_seen %s, observed %s", got[1], t0, t1)
		}
		// A DC no longer described is removed.
		if err := e.reg.RecordDomainControllers(ctx, e.a, c.ID, []connection.DCObservation{{DSAGUID: dcOne, Reachable: true}}, t1); err != nil {
			t.Fatal(err)
		}
		if got, _ = e.reg.DomainControllers(ctx, e.a, c.ID); len(got) != 1 {
			t.Errorf("after prune: %v", got)
		}
		// RLS: another tenant sees none and cannot record against this connection.
		if other, err := e.reg.DomainControllers(ctx, e.b, c.ID); err != nil || len(other) != 0 {
			t.Errorf("tenant B sees %v, %v", other, err)
		}
		if err := e.reg.RecordDomainControllers(ctx, e.b, c.ID, []connection.DCObservation{{DSAGUID: dcOne, Reachable: true}}, t1); err != nil {
			t.Fatal(err)
		}
		if got, _ = e.reg.DomainControllers(ctx, e.a, c.ID); len(got) != 1 {
			t.Errorf("tenant B's write reached tenant A: %v", got)
		}
		if n, _ := e.raw(e.b, `SELECT 1 FROM public.domain_controllers`); n != 0 {
			t.Errorf("tenant B's rows: %d", n)
		}
		if err := e.reg.RecordDomainControllers(ctx, e.a, c.ID, []connection.DCObservation{{DSAGUID: "not-a-guid"}}, t1); !errors.Is(err, connection.ErrInvalid) {
			t.Errorf("bad guid: %v", err)
		}
	})
}

func TestSyncIntervalIsPersistedWithADocumentedDefault(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		ctx := context.Background()
		c, err := e.reg.Create(ctx, e.a, connection.New{Kind: connection.KindADForest, DisplayName: "corp", CredentialID: cred, Transport: connection.TransportLDAPS})
		if err != nil {
			t.Fatal(err)
		}
		d, err := e.reg.SyncInterval(ctx, e.a, c.ID)
		if err != nil || d != connection.DefaultSyncInterval {
			t.Fatalf("interval = %s, %v; want %s", d, err, connection.DefaultSyncInterval)
		}
		if _, err := e.raw(e.a, `UPDATE public.connections SET sync_interval_seconds = 60 WHERE id = $1::uuid`, string(c.ID)); err == nil {
			t.Error("an interval below the floor was accepted")
		}
		if _, err := e.raw(e.a, `UPDATE public.connections SET sync_interval_seconds = 900 WHERE id = $1::uuid`, string(c.ID)); err != nil {
			t.Fatal(err)
		}
		if d, _ = e.reg.SyncInterval(ctx, e.a, c.ID); d != 15*time.Minute {
			t.Errorf("interval = %s, want 15m", d)
		}
	})
}
