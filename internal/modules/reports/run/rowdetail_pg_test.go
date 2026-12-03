package run_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/modules/reports/run"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/authz/authztest"
	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/report"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/reportsql"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant/tenanttest"
)

// The two tables stand in for directory_object_changes and directory_object_member_changes: the run job reads
// whatever dataset has the IDs of inventory.object_changes and inventory.object_change_members.
const changesDDL = `
CREATE TABLE public.rpt_changes (
  tenant_id uuid NOT NULL, connection_id uuid NOT NULL, change_id uuid NOT NULL, object_guid uuid NOT NULL, nc_guid uuid, parent_guid uuid,
  ancestry uuid[] NOT NULL DEFAULT '{}', ancestry_complete boolean NOT NULL DEFAULT true,
  change_kind text NOT NULL, object_kind text NOT NULL, name text NOT NULL, sam text NOT NULL, dn text NOT NULL,
  attrs text[] NOT NULL DEFAULT '{}', observed_at timestamptz NOT NULL, operation_id uuid, operation_principal text,
  m_added bigint NOT NULL DEFAULT 0, m_removed bigint NOT NULL DEFAULT 0, m_added_out bigint NOT NULL DEFAULT 0, m_removed_out bigint NOT NULL DEFAULT 0,
  PRIMARY KEY (tenant_id, change_id));
CREATE TABLE public.rpt_members (
  tenant_id uuid NOT NULL, connection_id uuid NOT NULL, change_id uuid NOT NULL, member_guid uuid NOT NULL, nc_guid uuid, parent_guid uuid,
  ancestry uuid[] NOT NULL DEFAULT '{}', ancestry_complete boolean NOT NULL DEFAULT true, action text NOT NULL, mname text NOT NULL,
  PRIMARY KEY (tenant_id, change_id, member_guid, action));
GRANT SELECT ON public.rpt_changes, public.rpt_members TO activediq_app;
ALTER TABLE public.rpt_changes ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.rpt_changes FORCE ROW LEVEL SECURITY;
CREATE POLICY rpt_c ON public.rpt_changes FOR SELECT USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
ALTER TABLE public.rpt_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.rpt_members FORCE ROW LEVEL SECURITY;
CREATE POLICY rpt_m ON public.rpt_members FOR SELECT USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY rpt_cw ON public.rpt_changes FOR INSERT WITH CHECK (true);
CREATE POLICY rpt_mw ON public.rpt_members FOR INSERT WITH CHECK (true);`

func anchorOn(table string, obj string) report.Anchor {
	return report.Anchor{ID: "t", Table: report.Ident(table), Mode: report.RowAnchor, Project: []report.Ident{report.Ident(obj)},
		Connection: "connection_id", NC: "nc_guid", Object: report.Ident(obj), Parent: "parent_guid", Ancestry: "ancestry", Complete: "ancestry_complete"}
}

func attrCol(id report.ColumnID, typ report.ValueType, col string) report.Column {
	c := report.Column{ID: id, Label: string(id), Type: typ, Source: report.Attr{Col: report.Ident(col)}, Default: true,
		Filter: []report.Op{report.OpEq, report.OpIn, report.OpPresent, report.OpAbsent}}
	if typ == report.TypeTextList {
		c.Filter = []report.Op{report.OpPresent, report.OpAbsent}
	}
	return c
}

func changeDatasets() (report.Dataset, report.Dataset) {
	ch := report.Dataset{ID: run.ChangeDataset, Base: report.Relation{Table: "rpt_changes"}, RowKey: report.SQL("{t}.change_id"),
		Anchors: []report.Anchor{anchorOn("rpt_changes", "object_guid")}, Freshness: report.FreshNCWatermark, Tables: []string{"rpt_changes"},
		Columns: []report.Column{
			attrCol("change_id", report.TypeGUID, "change_id"), attrCol("object_guid", report.TypeGUID, "object_guid"),
			attrCol("object_kind", report.TypeText, "object_kind"), attrCol("change_kind", report.TypeText, "change_kind"),
			attrCol("name", report.TypeText, "name"), attrCol("sam_account_name", report.TypeText, "sam"), attrCol("dn", report.TypeText, "dn"),
			attrCol("attributes_changed", report.TypeTextList, "attrs"), attrCol("observed_at", report.TypeTime, "observed_at"),
			attrCol("operation_id", report.TypeGUID, "operation_id"), attrCol("operation_principal", report.TypeText, "operation_principal"),
			attrCol("members_added", report.TypeInt, "m_added"), attrCol("members_removed", report.TypeInt, "m_removed"),
			attrCol("members_added_out_of_scope", report.TypeInt, "m_added_out"), attrCol("members_removed_out_of_scope", report.TypeInt, "m_removed_out"),
		}}
	mem := report.Dataset{ID: run.MemberDataset, Base: report.Relation{Table: "rpt_members"},
		RowKey:  report.SQL("{t}.change_id::text || ':' || {t}.member_guid::text || ':' || {t}.action"),
		Anchors: []report.Anchor{anchorOn("rpt_members", "member_guid")}, Freshness: report.FreshNCWatermark, Tables: []string{"rpt_members"},
		Columns: []report.Column{
			attrCol("change_id", report.TypeGUID, "change_id"), attrCol("member_guid", report.TypeGUID, "member_guid"),
			attrCol("action", report.TypeText, "action"), attrCol("member_name", report.TypeText, "mname"),
		}}
	return ch, mem
}

type changeCatalog struct {
	def    run.Definition
	mem    report.Dataset
	memSQL reportsql.Dataset
}

func (c changeCatalog) Definition(id string, _ int) (run.Definition, bool) {
	return c.def, id == string(c.def.Def.ID)
}

func (c changeCatalog) DatasetOf(id report.DatasetID) (report.Dataset, reportsql.Dataset, bool) {
	return c.mem, c.memSQL, id == run.MemberDataset
}

var (
	chGroup, chEdit, chCred = "00000000-0000-4000-8000-0000000000c1", "00000000-0000-4000-8000-0000000000c2", "00000000-0000-4000-8000-0000000000c3"
	chDel                   = "00000000-0000-4000-8000-0000000000c4"
	objG, objU              = "00000000-0000-4000-8000-0000000000d1", "00000000-0000-4000-8000-0000000000d2"
	opID                    = "00000000-0000-4000-8000-0000000000e1"
)


func setupChanges(t *testing.T, s *storetest.Server) *env {
	t.Helper()
	ctx := context.Background()
	d := s.NewMigratedDatabase(t)
	if err := d.ExecOwner(ctx, changesDDL); err != nil {
		t.Fatal(err)
	}
	tid := tenanttest.Seed(t, d.ExecOwner, "t")
	chg, mem := changeDatasets()
	at := time.Date(2026, 11, 14, 9, 45, 0, 0, time.UTC)
	insChange := func(id, obj, kind, attrs, op string, a, r, ao, ro int) {
		var opv any
		var pr any
		if op != "" {
			opv, pr = op, "ana.admin"
		}
		if err := d.ExecOwner(ctx, `INSERT INTO public.rpt_changes (tenant_id, connection_id, change_id, object_guid, nc_guid, change_kind, object_kind, name, sam, dn, attrs,
			observed_at, operation_id, operation_principal, m_added, m_removed, m_added_out, m_removed_out)
			VALUES ($1::uuid, $2::uuid, $3::uuid, $4::uuid, $5::uuid, $6, 'group', 'Sales', 'sales', 'CN=Sales,OU=Groups,DC=corp,DC=example', string_to_array($7, ','),
			$8, $9::uuid, $10, $11, $12, $13, $14)`, tid.String(), report.GUIDString(conn1), id, obj, report.GUIDString(nc1), kind, attrs, at, opv, pr, a, r, ao, ro); err != nil {
			t.Fatal(err)
		}
	}
	insChange(chGroup, objG, "edited", "member", "", 2, 1, 1, 0)
	insChange(chEdit, objU, "edited", "title,department", opID, 0, 0, 0, 0)
	insChange(chCred, objU, "credential", "pwdlastset", "", 0, 0, 0, 0)
	insChange(chDel, objU, "deleted", "", "", 0, 0, 0, 0)
	insMember := func(conn authz.ObjectID, g, action, name string) {
		if err := d.ExecOwner(ctx, `INSERT INTO public.rpt_members (tenant_id, connection_id, change_id, member_guid, nc_guid, action, mname)
			VALUES ($1::uuid, $2::uuid, $3::uuid, $4::uuid, $5::uuid, $6, $7)`, tid.String(), report.GUIDString(conn), chGroup, g, report.GUIDString(nc1), action, name); err != nil {
			t.Fatal(err)
		}
	}
	insMember(conn1, "00000000-0000-4000-8000-0000000000f2", "add", "Zed")
	insMember(conn1, "00000000-0000-4000-8000-0000000000f1", "add", "Ana")
	insMember(conn2, "00000000-0000-4000-8000-0000000000f3", "add", "Outsider") // out of scope: counted, never named
	insMember(conn1, "00000000-0000-4000-8000-0000000000f4", "remove", "Bea")

	db, err := store.Open(ctx, store.Config{DSN: d.AppDSN()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	var reg *reportsql.Registry
	if err := db.WithTenant(ctx, tid, func(ctx context.Context, tx store.Tx) error {
		sc, err := reportsql.CatalogSchema(ctx, tx)
		if err != nil {
			return err
		}
		reg, err = reportsql.NewRegistry(reportsql.Options{Schema: sc, SecretKey: func(string) bool { return false }}, chg, mem)
		return err
	}); err != nil {
		t.Fatalf("registry: %v", err)
	}
	sqlCh, _ := reg.Dataset(chg.ID)
	sqlMem, _ := reg.Dataset(mem.ID)
	def := report.Definition{ID: "tst-chg", Version: 1, Category: report.CategoryUsers, Title: "Changes", Dataset: chg.ID,
		Columns: []report.ColumnID{"name", "change_kind"}, Presets: []report.Preset{{ID: "all"}}}
	now := time.Now().UTC().Truncate(time.Second)
	e := &env{t: t, db: db, d: d, tid: tid, reg: jobs.NewRegistry(), sink: &recSink{}, clock: &now,
		scopes: &fakeScopes{m: map[string]authz.ReadScope{alice: authztest.ReadScope(grant(conn1)), bob: authztest.ReadScope(grant(conn1))}, e: map[string]error{}}}
	e.svc = &run.Service{DB: db, Jobs: e.reg, Scopes: e.scopes, Audit: e.sink,
		Catalog: changeCatalog{def: run.Definition{Def: def, SHA256: [32]byte{2}, Dataset: chg, SQL: sqlCh}, mem: mem, memSQL: sqlMem},
		Codec:   codec{}, Fresh: fresh{at: now.Add(-time.Minute)}, Now: func() time.Time { return *e.clock }}
	for _, k := range []jobs.Kind{e.svc.Kind(), e.svc.RetentionKind()} {
		if err := e.reg.Register(k); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

func (e *env) createChanges(who string) run.Run {
	e.t.Helper()
	r, _, err := e.svc.Create(context.Background(), run.CreateInput{Tenant: e.tid, Chain: chainOf(who), DefinitionID: "tst-chg", Params: []byte(`{}`)})
	if err != nil {
		e.t.Fatalf("Create: %v", err)
	}
	return r
}

func names(d run.RowDetail) []string {
	var out []string
	for _, m := range d.Names {
		out = append(out, m.Name)
	}
	return out
}

// T-2551: the detail is frozen with the run, counts cover the whole change, members outside the scope are
// counted and never named, and the cursor is bound to run, row and side.
func Test_row_detail_is_frozen_scoped_and_paged(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setupChanges(t, s)
		ctx := context.Background()
		r := e.createChanges(alice)
		e.work()
		read := func(who, key, side, cur string, limit int) (run.RowDetail, error) {
			return e.svc.RowDetail(ctx, e.tid, chainOf(who), r.ID, run.RowDetailQuery{RowKey: key, Side: side, Cursor: cur, Limit: limit})
		}
		// the whole change, first page of the added side
		d, err := read(alice, chGroup, "add", "", 1)
		if err != nil {
			t.Fatal(err)
		}
		if d.Detail.Added != 2 || d.Detail.AddedOut != 1 || d.Detail.Removed != 1 || d.Detail.ObjectGUID != objG || d.Detail.Operation != "" {
			t.Fatalf("detail = %+v", d.Detail)
		}
		if !slices.Equal(names(d), []string{"Ana"}) || d.Next == "" {
			t.Fatalf("page 1 = %v next %q", names(d), d.Next)
		}
		d2, err := read(alice, chGroup, "add", d.Next, 1)
		if err != nil || !slices.Equal(names(d2), []string{"Zed"}) || d2.Next != "" {
			t.Fatalf("page 2 = %v %q %v (the out-of-scope member must never be named)", names(d2), d2.Next, err)
		}
		if _, err := read(alice, chGroup, "remove", d.Next, 1); !errors.Is(err, run.ErrBadCursor) {
			t.Fatalf("a cursor of the added side on the removed side: %v", err)
		}
		if _, err := read(alice, chEdit, "add", d.Next, 1); !errors.Is(err, run.ErrBadCursor) {
			t.Fatalf("a cursor of another row: %v", err)
		}
		if rm, err := read(alice, chGroup, "remove", "", 0); err != nil || !slices.Equal(names(rm), []string{"Bea"}) {
			t.Fatalf("removed side = %v %v", names(rm), err)
		}
		// an edit through activeDIQ carries the operation and no members
		ed, err := read(alice, chEdit, "add", "", 0)
		if err != nil || ed.Detail.Operation != opID || ed.Detail.Principal != "ana.admin" || len(ed.Names) != 0 || !slices.Equal(ed.Detail.Attributes, []string{"title", "department"}) {
			t.Fatalf("edit = %+v %v", ed, err)
		}
		if cr, err := read(alice, chCred, "add", "", 0); err != nil || cr.Detail.Change != "credential" {
			t.Fatalf("credential = %+v %v", cr, err)
		}
		// frozen: the source rows can change or go, the detail does not
		if err := e.d.ExecOwner(ctx, `UPDATE public.rpt_changes SET name = 'Changed'`); err != nil {
			t.Fatal(err)
		}
		if err := e.d.ExecOwner(ctx, `DELETE FROM public.rpt_members`); err != nil {
			t.Fatal(err)
		}
		if f, err := read(alice, chGroup, "add", "", 0); err != nil || f.Detail.Name != "Sales" || !slices.Equal(names(f), []string{"Ana", "Zed"}) {
			t.Fatalf("after the source changed: %+v %v", f, err)
		}
		// gates and unknown rows
		if _, err := read(alice, "00000000-0000-4000-8000-0000000000ff", "add", "", 0); !errors.Is(err, run.ErrRowNotFound) {
			t.Fatalf("a rowKey not in the run: %v", err)
		}
		if _, err := read(bob, chGroup, "add", "", 0); !errors.Is(err, run.ErrRunNotFound) {
			t.Fatalf("another runner's run: %v", err)
		}
		e.scopes.set(alice, authztest.ReadScope(authz.ScopeGrant{Include: []authz.ScopeTerm{{Kind: authz.TermNamingContext, Connection: conn2, Root: nc1}}}))
		if _, err := read(alice, chGroup, "add", "", 0); !errors.Is(err, run.ErrScopeChanged) {
			t.Fatalf("a changed scope: %v", err)
		}
	})
}

// A report whose dataset is not the change history has no row detail: 404 for a real row key.
func Test_row_detail_refused_for_other_reports(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		r := e.create(alice, `{}`)
		e.work()
		p, err := e.svc.Page(context.Background(), e.tid, chainOf(alice), r.ID, run.PageQuery{})
		if err != nil || len(p.Rows) == 0 {
			t.Fatalf("page: %v", err)
		}
		_, err = e.svc.RowDetail(context.Background(), e.tid, chainOf(alice), r.ID, run.RowDetailQuery{RowKey: p.Rows[0].Key, Side: "add"})
		if !errors.Is(err, run.ErrRowNotFound) {
			t.Fatalf("got %v", err)
		}
	})
}
