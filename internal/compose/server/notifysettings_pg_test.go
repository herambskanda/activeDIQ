package server

// The mail settings read (M2a-F5 S3) through the real host chain: the console's RBAC authorizer, the
// built-in roles as seeded, and the booted notify module over a real PostgreSQL.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform"
	"github.com/skenzeriq/activediq/internal/platform/apihost"
	"github.com/skenzeriq/activediq/internal/platform/apihost/apitest"
	"github.com/skenzeriq/activediq/internal/platform/capability"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/owners"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

func TestGetNotifySettings_RBAC(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		r := nmSetup(t, s)
		const (
			platformAdmin = "f0000000-0000-4000-8000-000000000001"
			helpdesk      = "f0000000-0000-4000-8000-000000000002"
			tier0         = "f0000000-0000-4000-8000-000000000003"
			nobody        = "f0000000-0000-4000-8000-000000000004"
		)
		for _, tn := range []tenant.ID{r.a, r.b} {
			if err := r.db.WithTenant(r.ctx, tn, func(ctx context.Context, tx store.Tx) error { return rbac.SeedBuiltIns(ctx, tx, tn) }); err != nil {
				t.Fatal(err)
			}
		}
		assign := func(tn tenant.ID, acct, role string) {
			nmExec(t, r, tn, `INSERT INTO public.authz_assignments (tenant_id, account_id, role_id, valid_from, granted_by, assignment_state)
				SELECT $1::uuid, $2::uuid, r.id, now() - interval '1 hour', 'test', 'active' FROM public.authz_roles r WHERE r.tenant_id = $1::uuid AND r.role_name = $3`,
				tn.String(), acct, role)
			nmExec(t, r, tn, `INSERT INTO public.authz_assignment_roots (tenant_id, assignment_id, ordinal, is_exclude, root_kind, connection_id, root_guid)
				SELECT $1::uuid, a.id, 0, false, 'tenant', $1::uuid, $1::uuid FROM public.authz_assignments a WHERE a.tenant_id = $1::uuid AND a.account_id = $2::uuid`,
				tn.String(), acct)
		}
		for _, a := range []string{platformAdmin, helpdesk, tier0, nobody} {
			r.account(t, r.a, a, "active", "x", nil)
		}
		assign(r.a, nmOwner, rbac.TenantOwnerRole)
		assign(r.a, platformAdmin, "platform-administrator")
		assign(r.a, helpdesk, "helpdesk-operator")
		assign(r.a, tier0, "tier0-administrator")
		assign(r.b, nmOwnerB, rbac.TenantOwnerRole)

		contrib, _, err := bootModules(r.ctx, platform.Deps{DB: r.db, Jobs: r.reg, Audit: notifySink{}, ReadScopes: &rbac.LateReadScopes{}}, capability.NewSet(), directoryServices(r.db), owners.Lookup)
		if err != nil {
			t.Fatal(err)
		}
		var tags []apihost.TagHandlers
		for _, tg := range contrib.API() {
			if tg.Tag() == "notify" {
				tags = append(tags, tg)
			}
		}
		doc, err := apihost.LoadDocument()
		if err != nil {
			t.Fatal(err)
		}
		pol, err := apihost.LoadPolicy()
		if err != nil {
			t.Fatal(err)
		}
		az, err := rbacAuthorizer(r.db, noFacts{})
		if err != nil {
			t.Fatal(err)
		}
		cat := apitest.Catalogue(doc)
		door := rptDoor{}
		srv, err := apihost.Build(doc, tags, pol, cat, apihost.Ports{Authn: door, Authz: consoleAuthz{az, cat}, Limits: door, StepUp: door})
		if err != nil {
			t.Fatal(err)
		}
		get := func(who string, tn tenant.ID) (int, string) {
			req := httptest.NewRequest("GET", "/api/v1/notify/settings", nil)
			req.Header.Set("X-Who", who)
			req.Header.Set("X-Tenant", tn.String())
			req.RemoteAddr = "203.0.113.7:4444"
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, req)
			return w.Code, w.Body.String()
		}

		for name, who := range map[string]string{"tenant owner": nmOwner, "platform administrator": platformAdmin} {
			code, body := get(who, r.a)
			if code != http.StatusOK || !strings.Contains(body, `"allowedDomains":["ok.example"]`) || !strings.Contains(body, `"host":"127.0.0.1"`) ||
				!strings.Contains(body, `"passwordSet":false`) || strings.Contains(body, `"username"`) || strings.Contains(body, `"password"`) {
				t.Errorf("%s: %d %s", name, code, body)
			}
		}
		for name, who := range map[string]string{"helpdesk operator": helpdesk, "tier 0 administrator": tier0, "no role": nobody} {
			if code, body := get(who, r.a); code != http.StatusForbidden || strings.Contains(body, "ok.example") {
				t.Errorf("%s: %d %s, want 403 and no value", name, code, body)
			}
		}
		// Tenant B has nothing stored: its owner sees the empty default, never A's relay; A's owner holds
		// nothing in B.
		if code, body := get(nmOwnerB, r.b); code != http.StatusOK || strings.TrimSpace(body) != `{"allowedDomains":[]}` {
			t.Errorf("tenant B's owner: %d %s", code, body)
		}
		if code, body := get(nmOwner, r.b); code != http.StatusForbidden || strings.Contains(body, "ok.example") {
			t.Errorf("A's owner in B: %d %s", code, body)
		}
	})
}

// An existing tenant gets the new grant on the next start; a further start changes nothing.
func TestSeedBuiltIns_AddsNotifyRead(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		r := nmSetup(t, s)
		seed := func() {
			if err := r.db.WithTenant(r.ctx, r.a, func(ctx context.Context, tx store.Tx) error { return rbac.SeedBuiltIns(ctx, tx, r.a) }); err != nil {
				t.Fatal(err)
			}
		}
		holders := func() (got string, rows int) {
			if err := r.db.WithTenant(r.ctx, r.a, func(ctx context.Context, tx store.Tx) error {
				if err := tx.QueryRow(ctx, `SELECT count(*) FROM public.authz_role_permissions WHERE tenant_id = $1::uuid`, r.a.String()).Scan(&rows); err != nil {
					return err
				}
				return tx.QueryRow(ctx, `SELECT coalesce(string_agg(r.role_name, ',' ORDER BY r.role_name), '') FROM public.authz_role_permissions p
					JOIN public.authz_roles r ON r.tenant_id = p.tenant_id AND r.id = p.role_id
					WHERE p.tenant_id = $1::uuid AND p.permission = 'notify.settings.read'`, r.a.String()).Scan(&got)
			}); err != nil {
				t.Fatal(err)
			}
			return got, rows
		}
		seed()
		_, full := holders()
		nmExec(t, r, r.a, `DELETE FROM public.authz_role_permissions WHERE tenant_id = $1::uuid AND permission = 'notify.settings.read'`, r.a.String())
		seed()
		if h, n := holders(); h != "platform-administrator" || n != full {
			t.Fatalf("after the upgrade start: holders %q, %d rows, want platform-administrator and %d", h, n, full)
		}
		seed()
		if h, n := holders(); h != "platform-administrator" || n != full {
			t.Fatalf("after another start: holders %q, %d rows", h, n)
		}
	})
}
