package migration

import (
	"context"
	"testing"

	"github.com/skenzeriq/activediq/internal/directory"
	"github.com/skenzeriq/activediq/internal/modules/migration/parserhost"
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

// A host whose probe fails, and Windows whatever its probe says, gets a swept service with the importer
// off: the gate answers before it reads the database.
func TestModuleRefusesTheImporterWithoutAProvenSandbox(t *testing.T) {
	passes := func(context.Context, *parserhost.Host) error { return nil }
	fails := func(context.Context, *parserhost.Host) error { return parserhost.ErrUnavailable }
	for _, c := range []struct {
		name, goos string
		probe      func(context.Context, *parserhost.Host) error
		admitted   bool
	}{
		{"linux", "linux", passes, true},
		{"probe fails", "linux", fails, false},
		{"windows", "windows", passes, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			deps := platform.Deps{DB: &store.DB{}, Jobs: jobs.NewRegistry(), Audit: &audit.Chainer{}, BlobDir: t.TempDir()}
			m := New(deps, directory.Services{})
			m.goos, m.probe = c.goos, c.probe
			booted, err := module.Boot(context.Background(), []module.Entry{{ID: ModuleID, Module: m}}, capability.NewSet())
			if err != nil {
				t.Fatal(err)
			}
			if all, err := jobcontrib.All(booted); err != nil || len(all) != 1 || all[0].Kind.Name != SweepKind {
				t.Fatalf("the sweep is not scheduled: %+v %v", all, err)
			}
			if m.service.ParserAdmitted != c.admitted {
				t.Fatalf("admitted = %v", m.service.ParserAdmitted)
			}
			if c.admitted {
				return // the open gate asks the tenant's switch, which needs a database
			}
			if on, err := m.service.importerOn(context.Background(), nil, "tenant"); on || err != nil {
				t.Fatalf("importer on = %v %v", on, err)
			}
		})
	}
}
