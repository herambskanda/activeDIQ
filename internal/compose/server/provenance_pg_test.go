package server

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/writechange"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
	"github.com/skenzeriq/activediq/internal/platform/tenant/tenanttest"
)

type provEnv struct {
	t    *testing.T
	d    *storetest.Database
	ten  tenant.ID
	p    operation.Provenance
	next int
}

func newProvEnv(t *testing.T, s *storetest.Server) *provEnv {
	t.Helper()
	d := s.NewMigratedDatabase(t)
	db, err := store.Open(context.Background(), store.Config{DSN: d.AppDSN()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	return &provEnv{t: t, d: d, ten: tenanttest.Seed(t, d.ExecOwner, "prov"), p: newProvenance(db)}
}

// exec runs fixture SQL as the superuser.
func (e *provEnv) exec(sql string, args ...any) {
	e.t.Helper()
	c, err := e.d.Admin(context.Background())
	if err != nil {
		e.t.Fatal(err)
	}
	defer c.Close(context.Background())
	if _, err := c.Exec(context.Background(), sql, args...); err != nil {
		e.t.Fatal(err)
	}
}

func (e *provEnv) id() string {
	e.next++
	return fmt.Sprintf("bbbbbbbb-0000-4000-8000-%012d", e.next)
}

// local makes a local account created age days ago by `by` ("system" or an account).
func (e *provEnv) local(by string, age int) authority.Principal {
	e.t.Helper()
	id := e.id()
	e.exec(`INSERT INTO public.authn_accounts (tenant_id, id, kind, display_name, state, created_by, created_at)
VALUES ($1::uuid, $2::uuid, 'local', 'a', 'active', $3, now() - make_interval(days => $4))`, e.ten.String(), id, by, age)
	return authority.Principal{ID: authority.PrincipalID(id), Kind: authority.Human}
}

// directory makes a directory account on a known user object.
func (e *provEnv) directory(conn string) (authority.Principal, string) {
	e.t.Helper()
	id, guid := e.id(), e.id()
	e.object(conn, guid, "user")
	e.exec(`INSERT INTO public.authn_accounts (tenant_id, id, kind, display_name, state, created_by, directory_connection_id, directory_object_guid, created_at)
VALUES ($1::uuid, $2::uuid, 'directory', 'd', 'active', 'system', $3::uuid, $4::uuid, now() - interval '90 days')`, e.ten.String(), id, conn, guid)
	return authority.Principal{ID: authority.PrincipalID(id), Kind: authority.Human}, guid
}

func (e *provEnv) connection() string {
	id := e.id()
	e.exec(`INSERT INTO public.connections (tenant_id, id, kind, display_name, credential_id, transport_security)
VALUES ($1::uuid, $2::uuid, 'ad_forest', $2::text, $2::uuid, 'ldaps')`, e.ten.String(), id)
	return id
}

func (e *provEnv) object(conn, guid, kind string) {
	e.exec(`INSERT INTO public.directory_objects (tenant_id, connection_id, object_guid, kind, object_class, observed_at, state)
VALUES ($1::uuid, $2::uuid, $3::uuid, $4, $4, now(), 'live')`, e.ten.String(), conn, guid, kind)
}

func (e *provEnv) role(name string, builtIn bool, perms ...string) string {
	id := e.id()
	e.exec(`INSERT INTO public.authz_roles (tenant_id, id, role_name, built_in, tier) VALUES ($1::uuid, $2::uuid, $3, $4, 1)`, e.ten.String(), id, name, builtIn)
	for _, p := range perms {
		e.exec(`INSERT INTO public.authz_role_permissions (tenant_id, role_id, permission) VALUES ($1::uuid, $2::uuid, $3)`, e.ten.String(), id, p)
	}
	return id
}

func (e *provEnv) grant(role string, to authority.Principal, by string, state string) {
	e.exec(`INSERT INTO public.authz_assignments (tenant_id, account_id, role_id, granted_by, assignment_state)
VALUES ($1::uuid, $2::uuid, $3::uuid, $4, $5)`, e.ten.String(), string(to.ID), role, by, state)
}

func (e *provEnv) groupGrant(role, conn, group string) {
	e.exec(`INSERT INTO public.authz_assignments (tenant_id, subject_kind, group_connection_id, group_guid, role_id, granted_by)
VALUES ($1::uuid, 'group', $2::uuid, $3::uuid, $4::uuid, 'system')`, e.ten.String(), conn, group, role)
}

// wrote records a past operation of requester with one verified step.
func (e *provEnv) wrote(requester authority.Principal, plan operation.StepPlan) {
	e.t.Helper()
	body, err := json.Marshal(plan, json.Deterministic(true))
	if err != nil {
		e.t.Fatal(err)
	}
	id := e.id()
	e.exec(`INSERT INTO public.operations (tenant_id, id, action_id, action_version, origin, requester_id, requester_kind, state)
VALUES ($1::uuid, $2::uuid, 'ad.user.set', 1, 'console', $3, 'human', 'succeeded')`, e.ten.String(), id, string(requester.ID))
	e.exec(`INSERT INTO public.operation_items (tenant_id, operation_id, item_no, state, target) VALUES ($1::uuid, $2::uuid, 0, 'succeeded', '{}')`, e.ten.String(), id)
	e.exec(`INSERT INTO public.operation_steps (tenant_id, operation_id, item_no, step_no, state, plan, digest)
VALUES ($1::uuid, $2::uuid, 0, 0, 'verified', $3::jsonb, decode(repeat('00', 32), 'hex'))`, e.ten.String(), id, string(body))
}

func plan(conn, guid, kind string, diff ...operation.Change) operation.StepPlan {
	sp := operation.StepPlan{Kind: kind, Diff: diff}
	sp.Target.Connection, sp.Target.GUID = conn, guid
	return sp
}

// update is the Diff of an object update, named as writechange names it.
func (e *provEnv) update(op, attr string, values ...string) []operation.Change {
	e.t.Helper()
	attrs, err := writechange.UpdateAttrs([]writechange.Edit{{Op: op, Attribute: attr, Values: values}})
	if err != nil {
		e.t.Fatal(err)
	}
	var out []operation.Change
	for _, a := range attrs {
		out = append(out, operation.Change{Attribute: a.Name, After: a.Values, Secret: a.Secret})
	}
	return out
}

func (e *provEnv) tied(actor, subject authority.Principal) (bool, error) {
	return e.p.Tied(context.Background(), e.ten, actor, subject, time.Now().Add(-30*24*time.Hour))
}

func (e *provEnv) want(actor, subject authority.Principal, want bool) {
	e.t.Helper()
	got, err := e.tied(actor, subject)
	if err != nil || got != want {
		e.t.Fatalf("Tied = %v, %v; want %v", got, err, want)
	}
}

func TestProvenanceAccounts(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := newProvEnv(t, s)
		owner, a, b := e.local("system", 90), e.local("system", 90), e.local("system", 90)
		ownerRole := e.role("tenant-owner", true)
		e.grant(ownerRole, owner, "system", "revoked") // any assignment ever counts
		e.want(a, b, false)
		e.want(owner, a, false)

		// (a) and the erratum for system-created local accounts.
		made := e.local(string(a.ID), 1)
		e.want(a, made, true)
		e.want(b, made, false)
		e.want(a, e.local(string(a.ID), 31), false)
		fresh, fresh2 := e.local("system", 1), e.local("system", 2)
		e.want(owner, fresh, true)
		e.want(a, fresh, false)
		e.want(fresh, fresh2, true)
		e.want(owner, e.local("system", 31), false)

		// (b): a direct grant, revoked or not, and the owner role which lists no permission.
		approver := e.role("approver", false, "operation.approve")
		plain := e.role("plain", false, "directory.read")
		c, d, f := e.local("system", 90), e.local("system", 90), e.local("system", 90)
		e.grant(approver, c, string(a.ID), "revoked")
		e.grant(ownerRole, d, string(a.ID), "active")
		e.grant(plain, f, string(a.ID), "active")
		e.want(a, c, true)
		e.want(b, c, false)
		e.want(a, d, true)
		e.want(a, f, false)

		// (b): a role whose permissions were edited may have held approve at the grant.
		e.wrote(b, plan("", plain, "delegation.role.update", operation.Change{Attribute: "permissions",
			Before: []string{"operation.approve"}, After: []string{"directory.read"}}))
		e.want(a, f, true)
		// (b): adding approve to a role the subject holds.
		e.wrote(b, plan("", plain, "delegation.role.update", operation.Change{Attribute: "permissions",
			Before: []string{"directory.read"}, After: []string{"directory.read", "operation.approve"}}))
		e.want(b, f, true)

		// A missing account refuses; an API token may have none.
		ghost := authority.Principal{ID: authority.PrincipalID(e.id()), Kind: authority.Human}
		if _, err := e.tied(ghost, a); err == nil {
			t.Fatal("a human with no account was not an error")
		}
		if _, err := e.tied(a, ghost); err == nil {
			t.Fatal("a subject with no account was not an error")
		}
		token := authority.Principal{ID: "tok-1", Kind: authority.APIToken}
		e.want(token, a, false)
		e.want(a, token, false)

		// A query error refuses.
		e.exec(`REVOKE SELECT ON public.authz_assignments FROM activediq_app`)
		if _, err := e.tied(a, b); err == nil {
			t.Fatal("a failed read was not an error")
		}
	})
}

func TestProvenanceDirectory(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := newProvEnv(t, s)
		conn := e.connection()
		actor, other := e.local("system", 90), e.local("system", 90)
		approve := e.role("approver", false, "operation.approve")
		granting, nested := e.id(), e.id()
		e.object(conn, granting, "group")
		e.object(conn, nested, "group")
		e.groupGrant(approve, conn, granting)

		// (e): password and sign-in binding.
		u1, g1 := e.directory(conn)
		u2, g2 := e.directory(conn)
		e.wrote(actor, plan(conn, g1, "ad.user.resetPassword", operation.Change{Attribute: "~secret", Secret: true}))
		e.wrote(actor, plan(conn, g2, "ad.object.update", e.update("set", "altSecurityIdentities", "X509:x")...))
		uPwd, gPwd := e.directory(conn)
		e.wrote(actor, plan(conn, gPwd, "ad.object.update", e.update("set", "unicodePwd", "x")...))
		e.want(actor, u1, true)
		e.want(actor, u2, true)
		e.want(actor, uPwd, true)
		e.want(other, u1, false)
		for _, diff := range [][]operation.Change{
			e.update("set", "mail", "x@example.test"),
			e.update("clear", "mail"),
			e.update("set", "userPrincipalName", "x@example.test"),
		} {
			u, g := e.directory(conn)
			e.want(actor, u, false)
			e.wrote(actor, plan(conn, g, "ad.object.update", diff...))
			e.want(actor, u, true)
		}
		// (d) through an update's add:member.
		u6, g6 := e.directory(conn)
		e.wrote(actor, plan(conn, granting, "ad.object.update", e.update("add", "member", g6)...))
		e.want(actor, u6, true)

		// (d): into a group nested in the granting group, before the sync has seen either add.
		u3, g3 := e.directory(conn)
		e.wrote(actor, plan(conn, nested, "ad.group.addMember", operation.Change{Attribute: "~member", After: []string{g3}}))
		e.want(actor, u3, false)
		e.wrote(other, plan(conn, granting, "ad.group.addMember", operation.Change{Attribute: "~member", After: []string{nested}}))
		e.want(actor, u3, true)
		e.want(other, u3, true) // adding the group that holds the subject counts too

		// A group membership activeDIQ did not make alerts, and does not tie.
		u4, g4 := e.directory(conn)
		unexplained := func() bool {
			t.Helper()
			got, err := e.p.Unexplained(context.Background(), e.ten, u4, time.Now().Add(-30*24*time.Hour))
			if err != nil {
				t.Fatal(err)
			}
			return got
		}
		if unexplained() {
			t.Fatal("unexplained with no history")
		}
		e.exec(`INSERT INTO public.links (tenant_id, connection_id, source_guid, link_attr, target_guid) VALUES ($1::uuid, $2::uuid, $3::uuid, 'member', $4::uuid)`,
			e.ten.String(), conn, granting, g4)
		e.exec(`WITH c AS (INSERT INTO public.directory_object_changes (tenant_id, connection_id, object_guid, change_kind, object_kind, attributes_changed, observed_at)
VALUES ($1::uuid, $2::uuid, $3::uuid, 'edited', 'group', '{member}', now()) RETURNING change_id)
INSERT INTO public.directory_object_member_changes (tenant_id, connection_id, change_id, group_guid, member_guid, action, observed_at)
SELECT $1::uuid, $2::uuid, c.change_id, $3::uuid, $4::uuid, 'add', now() FROM c`, e.ten.String(), conn, granting, g4)
		if !unexplained() {
			t.Fatal("a new membership made outside activeDIQ was not reported")
		}
		e.want(actor, u4, false)

		// A member named by DN cannot be followed to an object, so the writer's ties are unknown: refused.
		writer := e.local("system", 90)
		u7, _ := e.directory(conn)
		e.want(writer, u7, false)
		e.wrote(writer, plan(conn, granting, "ad.object.update", e.update("add", "member", "CN=n,DC=example,DC=test")...))
		if _, err := e.tied(writer, u7); !errors.Is(err, errProvenanceUnresolved) {
			t.Fatalf("an unresolved member DN: %v", err)
		}

		// An object the inventory does not hold is unknown membership: refused.
		u5, g5 := e.directory(conn)
		e.exec(`UPDATE public.directory_objects SET state = 'out_of_scope' WHERE tenant_id = $1::uuid AND object_guid = $2::uuid`, e.ten.String(), g5)
		if _, err := e.tied(actor, u5); err == nil {
			t.Fatal("unknown membership was not an error")
		}
	})
}
