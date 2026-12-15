//go:build lab

package server

// M2a-F4 plan section 8 on the Samba lab (audit row A3): a user, a group, a computer and a contact are edited,
// moved and renamed in the directory after the first sync, and each step shows on the object's history through
// the incremental feed. The writes go through labadmin (LDAPS as Administrator), not samba-tool. The lab has one
// domain, so "a second connection's object is not shown" is proved here only as a caller scoped to another
// connection seeing nothing; the two-connection case is inventory's object_changes_test.

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/connector/labadmin"
	"github.com/skenzeriq/activediq/internal/directory/attr/guid"
	"github.com/skenzeriq/activediq/internal/directory/inventory"
	dsync "github.com/skenzeriq/activediq/internal/directory/sync"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/authz/authztest"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/reportsql"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

func TestLabObjectHistoryShowsEditMoveRename(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		r := newReportsRig(t, s)
		admin := labadmin.Dial(t, r.le.Port, r.le.Pool, "Administrator@"+labUPNSuffix, r.le.Values["LAB_ADMIN_PASSWORD"])
		users := "CN=Users," + labDom
		tag := fmt.Sprintf("f4s7-%d", time.Now().UnixNano()%1_000_000)
		// Created before the OU's children are moved into it, so it is deleted after them.
		ou := admin.CreateOU(tag, labDom)

		type object struct {
			kind, dn, guid string
			edit           func(dn string)
		}
		member := admin.CreateUser(tag+"-mem", users)
		objects := []*object{
			{kind: inventory.ObjectKindUsers, dn: admin.CreateUser(tag+"-usr", users),
				edit: func(dn string) { admin.ReplaceValuesOwned(dn, "department", "Finance") }},
			{kind: inventory.ObjectKindGroups, dn: admin.CreateGroup(tag+"-grp", users),
				edit: func(dn string) { admin.AddMemberDN(dn, member) }},
			{kind: inventory.ObjectKindComputers, dn: admin.CreateComputer(tag+"-pc", users),
				edit: func(dn string) { admin.SetUserAccountControl(dn, 4098) }},
			{kind: inventory.ObjectKindContacts, dn: admin.CreateContact(tag+"-con", users),
				edit: func(dn string) { admin.ReplaceValuesOwned(dn, "company", "Example") }},
		}
		for _, o := range objects {
			g, err := guid.FromBytes(admin.ObjectGUID(o.dn))
			if err != nil {
				t.Fatal(err)
			}
			o.guid = g.String()
		}

		cid := r.activateAndSync()
		var reader *inventory.ObjectHistoryReader
		if err := r.db.WithTenant(r.ctx, r.tid, func(ctx context.Context, tx store.Tx) error {
			sc, err := reportsql.CatalogSchema(ctx, tx)
			if err != nil {
				return err
			}
			reader, err = inventory.NewObjectHistoryReader(sc)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		read := func(o *object, scope authz.ReadScope) (got inventory.ObjectChanges, err error) {
			err = r.db.WithTenant(r.ctx, r.tid, func(ctx context.Context, tx store.Tx) (err error) {
				got, err = reader.ListObjectChanges(ctx, tx, r.tid, scope,
					inventory.ObjectChangesRequest{Kind: o.kind, Object: histObjectID(o.guid), Limit: 50})
				return err
			})
			return got, err
		}

		// The first pass after a full sync has no feed position, so it reads the whole domain again. It runs before
		// the edits: otherwise that read, not the feed, would pick them up.
		// The full read job has already chained that pass, so the enqueue here is normally a duplicate; it covers a
		// chain that could not queue. Either way one pass must run to completion now.
		if _, err := r.sync.Supervisor.enqueueIncremental(r.ctx, r.tid); err != nil {
			t.Fatalf("queueing the first incremental pass: %v", err)
		}
		if n := r.runKinds(dsync.JobIncremental); n != 1 {
			t.Fatalf("first incremental pass: %d jobs completed, want 1", n)
		}

		const cadence = 2 * time.Second
		r.sync.Supervisor.cadence = func(context.Context, tenant.ID) (time.Duration, error) { return cadence, nil }
		ctx, cancel := context.WithCancel(r.ctx)
		stopped := make(chan struct{})
		go func() { defer close(stopped); r.sync.Supervisor.runIncremental(ctx, r.tid) }()
		t.Cleanup(func() { cancel(); <-stopped })

		// Each step is waited for before the next, so one feed cycle never folds two steps into one row.
		step := func(what string, ok func(o *object, c inventory.ObjectChanges) bool) {
			t.Helper()
			deadline := time.Now().Add(3 * time.Minute)
			for _, o := range objects {
				for {
					r.runKinds(dsync.JobIncremental)
					got, err := read(o, r.scope)
					if err != nil {
						t.Fatalf("%s %s: %v", what, o.kind, err)
					}
					if ok(o, got) {
						break
					}
					if time.Now().After(deadline) {
						t.Fatalf("%s did not reach the %s history: %+v", what, o.kind, got.Items)
					}
					time.Sleep(300 * time.Millisecond)
				}
			}
		}
		newest := func(c inventory.ObjectChanges, change string) (string, bool) {
			if len(c.Items) == 0 || string(c.Items[0].Kind) != change {
				return "", false
			}
			return c.Items[0].DN, true
		}

		for _, o := range objects {
			o.edit(o.dn)
		}
		step("the edit", func(o *object, c inventory.ObjectChanges) bool {
			if o.kind == inventory.ObjectKindGroups {
				return len(c.Items) > 0 && c.Items[0].MembersAdded == 1
			}
			_, ok := newest(c, "edited")
			return ok
		})
		for _, o := range objects {
			o.dn = admin.Move(o.dn, ou)
		}
		step("the move", func(o *object, c inventory.ObjectChanges) bool {
			dn, ok := newest(c, "moved")
			return ok && dn == o.dn
		})
		for _, o := range objects {
			o.dn = admin.Rename(o.dn, "CN="+tag+"-renamed-"+o.kind)
		}
		step("the rename", func(o *object, c inventory.ObjectChanges) bool {
			dn, ok := newest(c, "renamed")
			return ok && dn == o.dn
		})

		// Made outside activeDIQ: no row names a principal.
		other := authztest.ReadScope(authz.ScopeGrant{Include: []authz.ScopeTerm{{Kind: authz.TermNamingContext,
			Connection: histObjectID("00000000-0000-4000-8000-00000000dead"), Root: histObjectID("00000000-0000-4000-8000-00000000beef")}}})
		for _, o := range objects {
			got, err := read(o, r.scope)
			if err != nil || got.Header.Connection != string(cid) {
				t.Fatalf("%s: %+v, %v", o.kind, got.Header, err)
			}
			for _, it := range got.Items {
				t.Logf("%s: %s %v dn=%q members +%d -%d", o.kind, it.Change, it.Attributes, it.DN, it.MembersAdded, it.MembersRemoved)
				if it.Principal != "" {
					t.Errorf("%s: a directory change names a principal: %+v", o.kind, it)
				}
			}
			if _, err := read(o, other); !errors.Is(err, inventory.ErrObjectNotFound) {
				t.Errorf("%s: scoped to another connection: %v, want ErrObjectNotFound", o.kind, err)
			}
		}
	})
}

func histObjectID(s string) authz.ObjectID {
	id, err := authz.ParseObjectID(s)
	if err != nil {
		panic(err)
	}
	return id
}
