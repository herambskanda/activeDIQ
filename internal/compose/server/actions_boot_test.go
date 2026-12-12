package server

import (
	"context"
	"testing"

	"github.com/skenzeriq/activediq/internal/directory"
	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/platform"

	"github.com/skenzeriq/activediq/internal/platform/capability"
	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/keys"
	"github.com/skenzeriq/activediq/internal/platform/keys/keystest"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
	"github.com/skenzeriq/activediq/internal/platform/store/owners"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

// The composed server must hand the modules' Actions to the Runner's registry: an unbound registry
// answers every module Action with "unknown action".
func TestModuleActionsBindIntoTheRegistry(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()
		db, _, _ := hardeningDB(t, s, 0)
		reg, err := operation.NewRegistry()
		if err != nil {
			t.Fatal(err)
		}
		c, _, err := bootModules(ctx, platform.Deps{DB: db, Jobs: jobs.NewRegistry(), ReadScopes: &rbac.LateReadScopes{}, Keys: keys.NewStore(keystest.New("kek-1")).KeySource()},
			capability.NewSet(capability.DirectoryAD, capability.DirectoryEntra, capability.TenantProvisioning),
			directory.Services{Connection: connection.NewRegistry(db), Source: stubSource{}, Reads: stubReads{}}, owners.Lookup)
		if err != nil {
			t.Fatalf("boot: %v", err)
		}
		if err := bindActions(reg, c); err != nil {
			t.Fatal(err)
		}
		if _, ok := reg.Lookup("migration.project.create"); !ok {
			t.Fatal("migration.project.create is not registered")
		}
		if err := bindActions(reg, c); err == nil {
			t.Fatal("a second bind must be refused")
		}
	})
}
