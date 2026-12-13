package server

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/compose/config"
	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/keys"
	"github.com/skenzeriq/activediq/internal/platform/secret"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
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
	})
}
