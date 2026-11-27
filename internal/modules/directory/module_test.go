package directory

import (
	"context"
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/directory"
	"github.com/skenzeriq/activediq/internal/directory/client"
	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/platform"
	"github.com/skenzeriq/activediq/internal/platform/capability"
	"github.com/skenzeriq/activediq/internal/platform/module"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
	"github.com/skenzeriq/activediq/internal/platform/store"
)

func boot(t *testing.T, deps platform.Deps, dir directory.Services) (*module.Contributions, error) {
	t.Helper()
	return module.Boot(context.Background(), []module.Entry{{ID: ModuleID, Module: New(deps, dir)}}, capability.NewSet(),
		module.WithKernelPermissions(nil))
}

// An install with no connector source registers the permission and no routes: the module hands the host
// nothing it cannot answer.
func TestUnconfiguredModuleRegistersOnlyItsPermission(t *testing.T) {
	c, err := boot(t, platform.Deps{}, directory.Services{})
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Permissions(); len(got) != 1 || got[0] != ReadPermission {
		t.Errorf("permissions = %v, want [%s]", got, ReadPermission)
	}
	if got := c.API(); len(got) != 0 {
		t.Errorf("api tags = %d, want none", len(got))
	}
}

// With a connector source configured but no store or read-scope producer the boot fails: a module never
// searches unscoped.
func TestConfiguredModuleWithoutProducerFailsBoot(t *testing.T) {
	dir := directory.Services{Connection: &connection.Registry{}, Source: nopSource{}, Reads: nil}
	if _, err := boot(t, platform.Deps{}, dir); err == nil {
		t.Fatal("boot succeeded without a store and a read-scope producer")
	}
	if _, err := buildSearch(nil, nil, nil); err == nil {
		t.Error("buildSearch accepted a nil producer")
	}
	if _, err := buildSearch(nil, txScopes{}, nil); err == nil {
		t.Error("buildSearch accepted no key custody (no local cursor key to fall back on)")
	}
}

// nopSource is a configured connector source that is never called: the boot fails before any use.
type nopSource struct{ client.ConnectorSource }

// A module built with a store and read scopes but no key custody refuses to build its handlers: the nil
// *keys.KeySource must not become a typed-nil interface that slips past buildSearch's guard and panics at
// the first cursor request.
func TestHandlersRefuseWithoutKeyCustody(t *testing.T) {
	m := New(platform.Deps{DB: &store.DB{}, ReadScopes: &rbac.LateReadScopes{}},
		directory.Services{Connection: &connection.Registry{}, Source: nopSource{}})
	_, err := m.handlers()
	if err == nil || !strings.Contains(err.Error(), "key custody") {
		t.Fatalf("handlers() = %v, want a key custody error", err)
	}
}
