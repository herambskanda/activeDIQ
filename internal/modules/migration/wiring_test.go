package migration

import (
	"context"
	"testing"

	"github.com/skenzeriq/activediq/internal/directory"
	"github.com/skenzeriq/activediq/internal/platform"
	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/capability"
	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/module"
	"github.com/skenzeriq/activediq/internal/platform/module/jobcontrib"
	"github.com/skenzeriq/activediq/internal/platform/store"
)

// The composed module schedules the sweep and only then turns the importer's gate on.
func TestModuleSchedulesTheSweep(t *testing.T) {
	deps := platform.Deps{DB: &store.DB{}, Jobs: jobs.NewRegistry(), Audit: &audit.Chainer{}, BlobDir: t.TempDir()}
	m := New(deps, directory.Services{})
	c, err := module.Boot(context.Background(), []module.Entry{{ID: ModuleID, Module: m}}, capability.NewSet())
	if err != nil {
		t.Fatal(err)
	}
	all, err := jobcontrib.All(c)
	if err != nil || len(all) != 1 || all[0].Kind.Name != SweepKind || all[0].Seed == nil {
		t.Fatalf("jobs = %+v %v", all, err)
	}
	if m.service == nil || !m.service.SweepScheduled {
		t.Fatal("the importer's gate is not on")
	}
	if m.service.Parser == nil {
		t.Fatal("no parser host composed")
	}
}

// With no blob store there is no sweep, so no service whose gate could be on.
func TestModuleWithoutABlobStoreSchedulesNothing(t *testing.T) {
	m := New(platform.Deps{DB: &store.DB{}, Jobs: jobs.NewRegistry(), Audit: &audit.Chainer{}}, directory.Services{})
	c, err := module.Boot(context.Background(), []module.Entry{{ID: ModuleID, Module: m}}, capability.NewSet())
	if err != nil {
		t.Fatal(err)
	}
	if all, err := jobcontrib.All(c); err != nil || len(all) != 0 || m.service != nil {
		t.Fatalf("jobs = %+v %v", all, err)
	}
}
