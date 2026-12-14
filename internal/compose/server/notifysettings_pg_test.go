package server

// The mail settings read (M2a-F5 S3) through the real host chain: the console's RBAC authorizer, the
// built-in roles as seeded, and the booted notify module over a real PostgreSQL.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/platform"
	"github.com/skenzeriq/activediq/internal/platform/apihost"
	"github.com/skenzeriq/activediq/internal/platform/apihost/apitest"
	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/capability"
	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/keys"
	"github.com/skenzeriq/activediq/internal/platform/keys/keystest"
	"github.com/skenzeriq/activediq/internal/platform/notify/delivery"
	"github.com/skenzeriq/activediq/internal/platform/notify/dispatchjob"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
	"github.com/skenzeriq/activediq/internal/platform/secret"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/owners"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// The two settings actions by name: only the generated modules.gen.go may import a module (ADR-0015 D3 M3a).
const (
	setRetentionAction       operation.ActionID = "reports.retention.set"
	updateMailSettingsAction operation.ActionID = "notify.settings.update"
	setMailLoginAction       operation.ActionID = "notify.settings.credentials.set"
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
		// An API token of the owner reads nothing: the read is personal to an account.
		tok := httptest.NewRequest("GET", "/api/v1/notify/settings", nil)
		tok.Header.Set("X-Who", nmOwner)
		tok.Header.Set("X-Tenant", r.a.String())
		tok.RemoteAddr = "203.0.113.7:4444"
		w := httptest.NewRecorder()
		tokenSrv, err := apihost.Build(doc, tags, pol, cat, apihost.Ports{Authn: tokenDoor{}, Authz: consoleAuthz{az, cat}, Limits: door, StepUp: door})
		if err != nil {
			t.Fatal(err)
		}
		tokenSrv.ServeHTTP(w, tok)
		if w.Code != http.StatusForbidden || strings.Contains(w.Body.String(), "ok.example") {
			t.Errorf("token principal: %d %s", w.Code, w.Body.String())
		}
		// A change aimed at another tenant is refused and changes neither tenant.
		put := func(who string, tn tenant.ID) int {
			req := httptest.NewRequest("PUT", "/api/v1/notify/settings", strings.NewReader(`{"allowedDomains":["evil.example"]}`))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Who", who)
			req.Header.Set("X-Tenant", tn.String())
			req.RemoteAddr = "203.0.113.7:4444"
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, req)
			return w.Code
		}
		if code := put(nmOwner, r.b); code != http.StatusForbidden {
			t.Errorf("A's owner changing B: %d, want 403", code)
		}
		if code := put(nmOwnerB, r.a); code != http.StatusForbidden {
			t.Errorf("B's owner changing A: %d, want 403", code)
		}
		// The relay login: every other caller is refused by the real chain before any write.
		creds := func(h http.Handler, who string, tn tenant.ID) int {
			req := httptest.NewRequest("PUT", "/api/v1/notify/settings/credentials", strings.NewReader(`{"username":"evil","password":"evil-pw"}`))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Who", who)
			req.Header.Set("X-Tenant", tn.String())
			req.RemoteAddr = "203.0.113.7:4444"
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			return w.Code
		}
		for name, c := range map[string]struct {
			h   http.Handler
			who string
			tn  tenant.ID
		}{"A's owner in B": {srv, nmOwner, r.b}, "B's owner in A": {srv, nmOwnerB, r.a}, "platform administrator": {srv, platformAdmin, r.a},
			"helpdesk operator": {srv, helpdesk, r.a}, "token principal": {tokenSrv, nmOwner, r.a}} {
			if code := creds(c.h, c.who, c.tn); code != http.StatusForbidden {
				t.Errorf("%s setting the relay login: %d, want 403", name, code)
			}
		}
		if code, body := get(nmOwner, r.a); code != http.StatusOK || strings.Contains(body, "evil.example") || !strings.Contains(body, "ok.example") {
			t.Errorf("A after the refused changes: %d %s", code, body)
		}
		if code, body := get(nmOwnerB, r.b); code != http.StatusOK || strings.TrimSpace(body) != `{"allowedDomains":[]}` {
			t.Errorf("B after the refused changes: %d %s", code, body)
		}
	})
}

// tokenDoor is rptDoor with the caller authenticated by an API token instead of a console session.
type tokenDoor struct{ rptDoor }

func (d tokenDoor) Authenticate(r *http.Request) (apihost.Principal, error) {
	p, err := d.rptDoor.Authenticate(r)
	p.Kind, p.SessionID = apihost.KindToken, ""
	return p, err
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

// Saves through the real authorizer: the tenant owner's report-settings and mail-settings changes pass
// the RBAC authorizer (the two classes are store classes) and are applied; a helpdesk operator's are not.
func TestSettingsSaves_RealAuthorizer(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		r := nmSetup(t, s)
		const helpdesk = "f0000000-0000-4000-8000-000000000002"
		if err := r.db.WithTenant(r.ctx, r.a, func(ctx context.Context, tx store.Tx) error { return rbac.SeedBuiltIns(ctx, tx, r.a) }); err != nil {
			t.Fatal(err)
		}
		r.account(t, r.a, helpdesk, "active", "x", nil)
		for _, a := range []struct{ acct, role string }{{nmOwner, rbac.TenantOwnerRole}, {helpdesk, "helpdesk-operator"}} {
			nmExec(t, r, r.a, `INSERT INTO public.authz_assignments (tenant_id, account_id, role_id, valid_from, granted_by, assignment_state)
				SELECT $1::uuid, $2::uuid, r.id, now() - interval '1 hour', 'test', 'active' FROM public.authz_roles r WHERE r.tenant_id = $1::uuid AND r.role_name = $3`,
				r.a.String(), a.acct, a.role)
			nmExec(t, r, r.a, `INSERT INTO public.authz_assignment_roots (tenant_id, assignment_id, ordinal, is_exclude, root_kind, connection_id, root_guid)
				SELECT $1::uuid, a.id, 0, false, 'tenant', $1::uuid, $1::uuid FROM public.authz_assignments a WHERE a.tenant_id = $1::uuid AND a.account_id = $2::uuid`,
				r.a.String(), a.acct)
		}
		az, err := rbacAuthorizer(r.db, noFacts{})
		if err != nil {
			t.Fatal(err)
		}
		reg, err := operation.NewRegistry()
		if err != nil {
			t.Fatal(err)
		}
		ok, err := buildOperation(operation.HoldsMinter, r.db, directoryFacts(nil), az, reg, nil, nil, jobs.NewRegistry(), fixedKeys{})
		if err != nil {
			t.Fatal(err)
		}
		cp := audit.NewCheckpointer(ok.Chainer, fixedKeys{}, noAnchor{})
		if err := r.db.WithTenant(r.ctx, r.a, func(ctx context.Context, tx store.Tx) error { return cp.InitTenant(ctx, tx, r.a) }); err != nil {
			t.Fatal(err)
		}
		contrib, _, err := bootModules(r.ctx, platform.Deps{DB: r.db, Jobs: r.reg, Audit: ok.Chainer, Authz: az, ReadScopes: &rbac.LateReadScopes{}, Runner: ok.Runner}, capability.NewSet(), directoryServices(r.db), owners.Lookup)
		if err != nil {
			t.Fatal(err)
		}
		if err := bindActions(reg, contrib); err != nil {
			t.Fatal(err)
		}
		save := func(who string, act operation.ActionID, in string) error {
			_, err := ok.Runner.RunStore(r.ctx, operation.Request{Tenant: r.a, Actor: authority.Chain{Requester: authority.Principal{ID: authority.PrincipalID(who), Kind: authority.Human}},
				Action: act, Input: []byte(in), Operation: step.OperationID("op-" + who + string(act)), FreshStepUp: true})
			return err
		}
		if err := save(nmOwner, setRetentionAction, `{"days":14}`); err != nil {
			t.Errorf("owner's report-settings save: %v", err)
		}
		if err := save(nmOwner, updateMailSettingsAction, `{"allowedDomains":["ok.example","two.example"]}`); err != nil {
			t.Errorf("owner's mail-settings save: %v", err)
		}
		if err := save(helpdesk, setRetentionAction, `{"days":9}`); err == nil {
			t.Error("helpdesk operator's report-settings save was accepted")
		}
		if err := save(helpdesk, updateMailSettingsAction, `{"allowedDomains":["evil.example"]}`); err == nil {
			t.Error("helpdesk operator's mail-settings save was accepted")
		}
	})
}

// The composed path with a relay that demands a login: the owner sets it through the composed runner and
// the composed dispatcher authenticates over TLS with the unsealed password.
func TestNotifyRelayLogin_Delivers(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		r := nmSetup(t, s)
		const pw = "composed-relay-pw"
		r.relA.RequireAuth("svc-mail", pw)
		ks := keys.NewStore(keystest.New("kek-1"))
		if err := r.db.WithTenant(r.ctx, r.a, func(ctx context.Context, tx store.Tx) error { return ks.Provision(ctx, tx, r.a) }); err != nil {
			t.Fatal(err)
		}
		reg, err := operation.NewRegistry()
		if err != nil {
			t.Fatal(err)
		}
		ok, err := buildOperation(operation.HoldsMinter, r.db, directoryFacts(nil), allowAuthz{}, reg, nil, nil, jobs.NewRegistry(), ks.KeySource())
		if err != nil {
			t.Fatal(err)
		}
		cp := audit.NewCheckpointer(ok.Chainer, fixedKeys{}, noAnchor{})
		if err := r.db.WithTenant(r.ctx, r.a, func(ctx context.Context, tx store.Tx) error { return cp.InitTenant(ctx, tx, r.a) }); err != nil {
			t.Fatal(err)
		}
		contrib, _, err := bootModules(r.ctx, platform.Deps{DB: r.db, Jobs: jobs.NewRegistry(), Audit: ok.Chainer, Authz: allowAuthz{}, ReadScopes: &rbac.LateReadScopes{},
			Runner: ok.Runner, Keys: ks.KeySource()}, capability.NewSet(), directoryServices(r.db), owners.Lookup)
		if err != nil {
			t.Fatal(err)
		}
		if err := bindActions(reg, contrib); err != nil {
			t.Fatal(err)
		}
		password := secret.FromBytes([]byte(pw))
		defer password.Destroy()
		if _, err := ok.Runner.RunStore(r.ctx, operation.Request{Tenant: r.a, Actor: authority.Chain{Requester: authority.Principal{ID: nmOwner, Kind: authority.Human}},
			Action: setMailLoginAction, Input: []byte(`{"username":"svc-mail"}`), Operation: "op-login", FreshStepUp: true,
			Secrets: map[int]secret.Secret{0: password}}); err != nil {
			t.Fatal(err)
		}
		j, err := buildNotify(r.ctx, r.db, notifySink{}, r.reg, r.eg, map[string]delivery.Renderer{"test.login": nmText{}}, nmOrigin, r.a, ks.KeySource(), dispatchjob.Config{Every: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		if err := r.db.WithTenant(r.ctx, r.a, func(ctx context.Context, tx store.Tx) error { return j.Schedule(ctx, tx, r.a) }); err != nil {
			t.Fatal(err)
		}
		w, err := jobs.NewWorker(r.db, r.reg, jobs.WorkerConfig{Holder: "n1", PollMin: 10 * time.Millisecond, PollMax: 50 * time.Millisecond})
		if err != nil {
			t.Fatal(err)
		}
		wctx, cancel := context.WithCancel(r.ctx)
		done := make(chan error, 1)
		go func() { done <- w.Run(wctx) }()
		t.Cleanup(func() { cancel(); <-done })
		r.enqueue(t, r.a, "login-1", "test.login", delivery.Recipient{Address: "owner@ok.example"}, nil)
		nmWait(t, 60*time.Second, "the authenticated mail", func() bool { return len(r.relA.Messages()) == 1 })
		if m := r.relA.Messages()[0]; !m.TLS || m.AuthUser != "svc-mail" {
			t.Fatalf("message TLS=%v user=%q", m.TLS, m.AuthUser)
		}
	})
}

type nmText struct{}

func (nmText) Render(context.Context, store.Tx, delivery.Delivery) (delivery.Content, error) {
	return delivery.Content{Subject: "s", Text: "t"}, nil
}
