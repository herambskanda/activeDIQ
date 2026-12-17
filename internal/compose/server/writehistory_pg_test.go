package server

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/accountkind"
	"github.com/skenzeriq/activediq/internal/directory/attr/unicodepwd"
	"github.com/skenzeriq/activediq/internal/directory/writechange"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/operation/digest"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
	"github.com/skenzeriq/activediq/internal/platform/tenant/tenanttest"
)

// historyRig is a migrated database with one tenant, written to as the administrator.
type historyRig struct {
	t  *testing.T
	d  *storetest.Database
	db *store.DB
	tn tenant.ID
}

func newHistoryRig(t *testing.T, s *storetest.Server) *historyRig {
	t.Helper()
	d := s.NewMigratedDatabase(t)
	db, err := store.Open(context.Background(), store.Config{DSN: d.AppDSN()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	return &historyRig{t: t, d: d, db: db, tn: tenanttest.Seed(t, d.ExecOwner, "A")}
}

func (p *historyRig) exec(sql string, args ...any) {
	p.t.Helper()
	ctx := context.Background()
	c, err := p.d.Admin(ctx)
	if err != nil {
		p.t.Fatal(err)
	}
	defer c.Close(ctx)
	if _, err := c.Exec(ctx, sql, args...); err != nil {
		p.t.Fatal(err)
	}
}

// seedStep writes one operation with one step holding plan, the operation 90 days
// old, the step stepAge days old: the window is read on the step.
func (p *historyRig) seedStep(n int, state string, plan operation.StepPlan, stepAge int) string {
	p.t.Helper()
	id := fmt.Sprintf("00000000-0000-4000-8000-%012d", n+1)
	body, err := json.Marshal(plan, json.Deterministic(true))
	if err != nil {
		p.t.Fatal(err)
	}
	p.exec(`INSERT INTO public.operations (tenant_id, id, action_id, action_version, origin, requester_id, requester_kind, via, state, created_at)
VALUES ($1::uuid, $2::uuid, 'ad.user.set', 1, 'api', 'alice', 'human', '[{"ID":"tok","Kind":"api_token"}]', 'succeeded', now() - interval '90 days')`, p.tn.String(), id)
	p.exec(`INSERT INTO public.operation_items (tenant_id, operation_id, item_no, state, target) VALUES ($1::uuid, $2::uuid, 0, 'succeeded', '{}')`, p.tn.String(), id)
	p.exec(`INSERT INTO public.operation_steps (tenant_id, operation_id, item_no, step_no, state, plan, digest, updated_at)
VALUES ($1::uuid, $2::uuid, 0, 0, $3, $4::jsonb, decode(repeat('00', 32), 'hex'), now() - make_interval(days => $5))`, p.tn.String(), id, state, string(body), stepAge)
	return id
}

// changes is a Diff as the lifecycle Actions build it from writechange's digest attributes.
func changes(t *testing.T) func([]digest.Attr, error) []operation.Change {
	return func(attrs []digest.Attr, err error) []operation.Change {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		var out []operation.Change
		for _, a := range attrs {
			out = append(out, operation.Change{Attribute: a.Name, After: a.Values, Secret: a.Secret})
		}
		return out
	}
}

func TestWriteHistory(t *testing.T) {
	const conn, user, group, made = "aaaaaaaa-0000-4000-8000-000000000001", "aaaaaaaa-0000-4000-8000-000000000002",
		"aaaaaaaa-0000-4000-8000-000000000003", "aaaaaaaa-0000-4000-8000-000000000004"
	on := func(guid, kind string, diff []operation.Change) operation.StepPlan {
		sp := operation.StepPlan{Kind: kind, Diff: diff}
		sp.Target.Connection, sp.Target.GUID = conn, guid
		return sp
	}
	of := changes(t)
	update := func(op, attr string, values ...string) []operation.Change {
		return of(writechange.UpdateAttrs([]writechange.Edit{{Op: op, Attribute: attr, Values: values}}))
	}
	create := func(secret bool) []operation.Change {
		return of(writechange.CreateAttrs(writechange.CreateSpec{RDN: "n", HasSecret: secret,
			Set: []writechange.Edit{{Op: "set", Attribute: "userPrincipalName", Values: []string{"n@example.test"}}}}))
	}
	// object is the n-th object a single step writes, so no case can stand in for another.
	object := func(n int) string { return fmt.Sprintf("cccccccc-0000-4000-8000-%012d", n) }
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		p := newHistoryRig(t, s)
		n := 0
		seed := func(state string, plan operation.StepPlan, stepAge int) string {
			n++
			return p.seedStep(n, state, plan, stepAge)
		}
		made1 := func(op string, at string) {
			p.exec(`INSERT INTO public.operation_directory_refs (tenant_id, operation_id, item_no, step_no, connection_id, naming_context, object_guid, class, kind)
VALUES ($1::uuid, $2::uuid, 0, 0, $3, 'nc', $4::uuid, 'user', 'create')`, p.tn.String(), op, conn, at)
		}
		seed("verified", on(user, "ad.user.resetPassword", []operation.Change{{Attribute: accountkind.AttrSecret, Secret: true}}), 1)
		seed("undone", on(object(1), "ad.object.update", update("set", "mail", "x@example.test")), 1)
		seed("verified", on(object(2), "ad.object.update", update("clear", "mail")), 1)
		seed("verified", on(object(3), "ad.object.update", update("set", "userPrincipalName", "x@example.test")), 1)
		seed("verified", on(object(4), "ad.object.update", update("add", "altSecurityIdentities", "X509:x")), 1)
		seed("verified", on(object(5), "ad.object.update", update("remove", "altSecurityIdentities", "X509:x")), 1)
		seed("verified", on(object(6), "ad.object.update", update("set", "unicodePwd", "x")), 1)
		seed("verify_failed", on(group, "ad.group.addMember", of(writechange.GroupMemberAttrs(user, "user"))), 1)
		seed("verified", on(object(7), "ad.object.update", update("add", "member", user)), 1)
		seed("verified", on(object(8), "ad.object.update", update("set", "member", user)), 1)
		seed("verified", on(object(9), "ad.object.update", update("add", "member", "CN=n,DC=example,DC=test")), 1)
		seed("verified", on(object(10), "ad.object.update", update("remove", "member", user)), 1)
		seed("verified", on(group, writechange.KeyGroupMemberRemove, of(writechange.GroupMemberAttrs(user, "user"))), 1)
		seed("verified", on(object(11), "ad.object.update", update("set", "mail", "x@example.test")), 31)
		seed("planned", on(object(12), "ad.object.update", update("set", "mail", "x@example.test")), 1)
		made1(seed("verified", on("", "ad.object.create", create(true)), 1), made)
		made1(seed("verified", on("", "ad.object.create", create(false)), 1), object(13))
		seed("failed", on("", "ad.object.create", create(false)), 1)

		read := func(tn tenant.ID) []operation.HistoryWrite {
			var out []operation.HistoryWrite
			if err := p.db.WithTenant(context.Background(), tn, func(ctx context.Context, tx store.Tx) error {
				var err error
				out, err = operation.WriteHistory(ctx, tx, tn, time.Now().Add(-30*24*time.Hour), unicodepwd.Attribute) // rule 8 looks 30 days back
				return err
			}); err != nil {
				t.Fatal(err)
			}
			return out
		}
		var got []string
		for _, w := range read(p.tn) {
			if !w.By("alice") || !w.By("tok") || w.By("bob") {
				t.Fatalf("chain: %+v", w)
			}
			switch {
			case w.Unresolved:
				got = append(got, "unresolved "+w.Object)
			case slices.Contains(w.Members, user):
				got = append(got, "member "+w.Object)
			case w.Credential && w.Binding:
				got = append(got, "create "+w.Object)
			case w.Credential:
				got = append(got, "password "+w.Object)
			case w.Binding:
				got = append(got, "binding "+w.Object)
			}
		}
		slices.Sort(got)
		want := []string{"binding " + object(1), "binding " + object(2), "binding " + object(3), "binding " + object(4),
			"binding " + object(5), "binding " + object(13), "create " + made, "member " + group, "member " + object(7),
			"member " + object(8), "password " + object(6), "password " + user, "unresolved ", "unresolved " + object(9)}
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Fatalf("history = %v, want %v", got, want)
		}
		other := tenanttest.Seed(t, p.d.ExecOwner, "B")
		if h := read(other); len(h) != 0 {
			t.Fatalf("another tenant sees %v", h)
		}
	})
}
