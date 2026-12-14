package library_test

// M2a-report-old-dns, the stored surfaces. A scoped run of the shipped usr-06 over the real inventory dataset
// must not carry the DN of an earlier move in its page, widget, row detail or export file. The domain-wide run
// of the same world is the control: it proves each probe can see the old DN.

import (
	"context"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/modules/reports"
	"github.com/skenzeriq/activediq/internal/modules/reports/export"
	"github.com/skenzeriq/activediq/internal/modules/reports/library"
	"github.com/skenzeriq/activediq/internal/modules/reports/run"
	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/blob"
	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/report"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

const (
	oldOU    = "Secret-Ward"
	hHidden  = "dddddddd-0000-4000-8000-000000000009"
	wideWho  = "00000000-0000-4000-8000-0000000000a1"
	scopeWho = "00000000-0000-4000-8000-0000000000b2"
)

type byActor map[string]authz.ReadScope

func (b byActor) For(_ context.Context, _ store.Tx, _ tenant.ID, c authority.Chain, _ authz.Permission) (authz.ReadScope, error) {
	return b[string(c.Requester.ID)], nil
}

type nopSink struct{}

func (nopSink) Append(context.Context, store.Tx, audit.Event) error { return nil }

type allowAll struct{}

func (allowAll) Allow(context.Context, tenant.ID, authority.Chain, authz.Permission) (bool, error) {
	return true, nil
}

type fresh struct {
	c  authz.ObjectID
	at time.Time
}

func (f fresh) Freshness(_ context.Context, _ tenant.ID, _ []authz.ObjectID, now time.Time) (run.FreshnessRead, error) {
	ws := []report.NCWatermark{{Connection: f.c, NC: rpID(hDom), LastPassAt: f.at, State: report.NCOK}}
	return run.FreshnessRead{Label: report.Label(ws, time.Hour, now), Threshold: time.Hour}, nil
}

type stored struct {
	t    *testing.T
	e    *env
	reg  *jobs.Registry
	runs *run.Service
	exp  *export.Service
	now  time.Time
}

func requester(who string) authority.Chain {
	return authority.Chain{Requester: authority.Principal{ID: authority.PrincipalID(who), Kind: authority.Human}}
}

// storedSetup: alice is edited in an OU only wideWho sees, then moved into the OU scopeWho sees.
func storedSetup(t *testing.T, s *storetest.Server) *stored {
	t.Helper()
	e := setup(t, s)
	c := e.adA
	e.hStructure(t, c)
	base := time.Now().UTC().Truncate(time.Second).Add(-10 * time.Hour)
	alice := func(dnOU, parent, desc string) inventory.Observation {
		o := hUser{guid: hGUID(1, 1), sam: "alice", rid: 1101, uac: i64(uacNormal), read: 15, parent: parent}.obs()
		o.DN = "CN=alice,OU=" + dnOU + ",DC=example,DC=test"
		o.Attributes = map[string]any{"description": desc}
		return o
	}
	step := func(h int, obs ...inventory.Observation) {
		t.Helper()
		if _, err := e.populate(t, c, base.Add(time.Duration(h)*time.Hour), obs...); err != nil {
			t.Fatal(err)
		}
	}
	step(1, ouObs(hHidden, oldOU, hDom, hDom), alice(oldOU, hHidden, "v1"))
	if err := e.pass(t, c, hDom, base.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	step(3, alice(oldOU, hHidden, "v2"))
	step(4, alice("People", hOU, "v2"))

	lib, err := library.Load(library.Shipped(), library.Options{Datasets: inventory.Datasets(), Registry: e.registry(t)})
	if err != nil {
		t.Fatal(err)
	}
	bs, err := blob.NewFS(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	x := &stored{t: t, e: e, reg: jobs.NewRegistry(), now: time.Now().UTC().Truncate(time.Second)}
	clock := func() time.Time { return x.now }
	scopes := byActor{wideWho: e.scopeNC(c), scopeWho: e.scopeOU(c)}
	x.runs = &run.Service{DB: e.db, Jobs: x.reg, Scopes: scopes, Audit: nopSink{}, Catalog: lib, Codec: reports.Codec{},
		Fresh: fresh{c: rpID(string(c)), at: x.now.Add(-time.Minute)}, Now: clock}
	x.exp = &export.Service{DB: e.db, Jobs: x.reg, Runs: x.runs, Blob: bs, Audit: nopSink{}, Now: clock, Authz: allowAll{}}
	for _, k := range []jobs.Kind{x.runs.Kind(), x.runs.RetentionKind(), x.exp.Kind()} {
		if err := x.reg.Register(k); err != nil {
			t.Fatal(err)
		}
	}
	return x
}

// work executes the claimable jobs, exports first, so an export whose source run is still queued has to poll.
func (x *stored) work() {
	x.t.Helper()
	ctx := context.Background()
	cl, err := jobs.Claim(ctx, x.e.db, x.reg.TenantLeases(), 20)
	if err != nil {
		x.t.Fatal(err)
	}
	slices.SortStableFunc(cl, func(a, b jobs.Claimed) int {
		return strings.Compare(a.Kind, b.Kind) // reports.export sorts before reports.run
	})
	for _, c := range cl {
		if _, err := jobs.NewRunner(x.e.db, x.reg).Execute(ctx, c); err != nil {
			x.t.Fatalf("Execute %s: %v", c.Kind, err)
		}
	}
}

func (x *stored) finishedRun(who string) run.ID {
	x.t.Helper()
	r, _, err := x.runs.Create(context.Background(), run.CreateInput{Tenant: x.e.a, Chain: requester(who), DefinitionID: "usr-06",
		// 30 days: a rerun after ResultRetention still has the change in its window. Showing hidden rows
		// is what makes the run freeze a row detail.
		Preset: "modified", Params: jsontext.Value(`{"period":{"kind":"last_days","days":30},"showHidden":["automatic_updates"]}`)})
	if err != nil {
		x.t.Fatal(err)
	}
	x.work()
	return r.ID
}

// file waits for the export to finish and returns its bytes. A polled export is claimable after PollEvery.
func (x *stored) file(who string, id export.ID) string {
	x.t.Helper()
	ctx := context.Background()
	deadline := time.After(4 * export.PollEvery)
	for {
		x.work()
		got, err := x.exp.Get(ctx, x.e.a, requester(who), id)
		if err != nil {
			x.t.Fatal(err)
		}
		if got.State == export.StateSucceeded {
			break
		}
		if got.State != export.StateQueued && got.State != export.StateRunning {
			x.t.Fatalf("export is %s", got.State)
		}
		select {
		case <-deadline:
			x.t.Fatalf("export still %s", got.State)
		case <-time.After(200 * time.Millisecond):
		}
	}
	d, err := x.exp.Download(ctx, x.e.a, requester(who), id)
	if err != nil {
		x.t.Fatal(err)
	}
	defer d.Reader.Close()
	b, err := io.ReadAll(d.Reader)
	if err != nil {
		x.t.Fatal(err)
	}
	return string(b)
}

// surfaces is every stored read of one run by its runner, each as one string.
func (x *stored) surfaces(who string, rid run.ID) map[string]string {
	x.t.Helper()
	ctx, out := context.Background(), map[string]string{}
	cells := func(rows []run.StoredRow) string {
		var b strings.Builder
		for _, r := range rows {
			for _, c := range r.Cells {
				b.Write(c.DigestValue())
				b.WriteByte('\n')
			}
		}
		return b.String()
	}
	page, err := x.runs.Page(ctx, x.e.a, requester(who), rid, run.PageQuery{})
	if err != nil || len(page.Rows) == 0 {
		x.t.Fatalf("page: %d rows, %v", len(page.Rows), err)
	}
	out["page"] = cells(page.Rows)
	// run.Latest is not a surface here: usr-06 declares no table widget, and widget rows go through Page.
	for _, r := range page.Rows {
		d, err := x.runs.RowDetail(ctx, x.e.a, requester(who), rid, run.RowDetailQuery{RowKey: r.Key, Side: "add"})
		if err != nil {
			x.t.Fatalf("row detail: %v", err)
		}
		b, err := jsonv2.Marshal(d.Detail)
		if err != nil {
			x.t.Fatal(err)
		}
		out["detail"] += string(b) + "\n"
	}
	ex, err := x.exp.Create(ctx, x.e.a, requester(who), rid, export.CSV)
	if err != nil {
		x.t.Fatal(err)
	}
	out["export"] = x.file(who, ex.ID)
	return out
}

func Test_stored_results_hide_the_old_dn_from_scoped(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		x := storedSetup(t, s)
		for name, got := range x.surfaces(wideWho, x.finishedRun(wideWho)) {
			if !strings.Contains(got, oldOU) {
				t.Errorf("domain-wide %s does not show the old DN: the probe proves nothing\n%s", name, got)
			}
		}
		for name, got := range x.surfaces(scopeWho, x.finishedRun(scopeWho)) {
			if strings.Contains(got, oldOU) {
				t.Errorf("scoped %s names the old OU\n%s", name, got)
			}
		}
	})
}

// A file made for delivery reaches recipients nobody scope-checks, so it has no change DN even for a
// domain-wide owner, including when the run had expired and the export waited for a queued rerun.
func Test_delivery_export_blanks_the_change_dn(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		x := storedSetup(t, s)
		ctx := context.Background()
		rid := x.finishedRun(wideWho)
		check := func(label string) {
			t.Helper()
			ex, err := x.exp.CreateForDelivery(ctx, x.e.a, requester(wideWho), rid, export.CSV)
			if err != nil {
				t.Fatalf("%s: %v", label, err)
			}
			got := x.file(wideWho, ex.ID)
			if !strings.Contains(got, "alice") || strings.Contains(got, oldOU) || strings.Contains(got, "DC=example") {
				t.Errorf("%s delivery file must have the rows and no DN:\n%s", label, got)
			}
		}
		check("live run")
		x.now = x.now.Add(run.ResultRetention + time.Hour)
		check("rerun of an expired run")
	})
}
