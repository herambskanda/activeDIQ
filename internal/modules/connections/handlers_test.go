package connections_test

// The connection routes (M2a-F3 S1) through the real API host, operation runner, registry and
// lifecycle service. The ports (session, permission, step-up), the connector and the credential port
// are fakes; the real credential adapter is tested beside it, in connector/credential/sealed.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/skenzeriq/activediq/internal/directory/attr/secretattr"
	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/modules/connections"
	"github.com/skenzeriq/activediq/internal/platform/apihost"
	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/fleet/fleetsql"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
	"github.com/skenzeriq/activediq/internal/platform/tenant/tenanttest"
)

const routesForest = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"

type routesAudit struct {
	mu  sync.Mutex
	evs []audit.Event
}

func (r *routesAudit) Append(_ context.Context, _ store.Tx, ev audit.Event) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.evs = append(r.evs, ev)
	return nil
}

func (r *routesAudit) AppendPlatform(ctx context.Context, tx store.Tx, ev audit.Event) error {
	return r.Append(ctx, tx, ev)
}

type routesConnector struct {
	res   connection.VerifyResult
	calls int
	last  connection.VerifyRequest
}

func (c *routesConnector) VerifyConnection(_ context.Context, r connection.VerifyRequest) (connection.VerifyResult, error) {
	c.calls++
	c.last = r
	return c.res, nil
}

func routesPass() connection.VerifyResult {
	return connection.VerifyResult{DirectoryIdentity: routesForest, CheckListVersion: 1, Verdict: connection.VerdictPass,
		Outcomes: map[connection.Check]connection.Outcome{"V1": connection.OutcomePass, "V5": connection.OutcomePass,
			"V7": connection.OutcomePass, "V8": connection.OutcomePass}}
}

// routesPorts is the host's session, permission, limit and step-up ports, and the handler's and the
// runner's twins of the last two. Each request reads the fields as they are then.
type routesPorts struct {
	p              apihost.Principal
	permitted      bool
	runnerRefuses  bool
	steppedUp      bool
	handlerStepped bool
}

func (s *routesPorts) Authenticate(*http.Request) (apihost.Principal, error) { return s.p, nil }
func (s *routesPorts) CheckCSRF(*http.Request, apihost.Principal) error      { return nil }
func (s *routesPorts) Allow(context.Context, apihost.Principal, string, string) (bool, error) {
	return s.permitted, nil
}
func (s *routesPorts) AllowIP(context.Context, string, string) (apihost.Decision, error) {
	return apihost.Decision{Allowed: true}, nil
}
func (s *routesPorts) AllowPrincipal(context.Context, string, apihost.Principal) (apihost.Decision, error) {
	return apihost.Decision{Allowed: true}, nil
}
func (s *routesPorts) Fresh(context.Context, apihost.Principal) (bool, error) {
	return s.steppedUp, nil
}

type routesHandlerStepUp struct{ s *routesPorts }

func (h routesHandlerStepUp) Fresh(context.Context, tenant.ID, string) (bool, error) {
	return h.s.handlerStepped, nil
}

type routesAuthz struct{ s *routesPorts }

func (a routesAuthz) FactsQuery(_ authority.Chain, _ authz.Permission, t authority.TargetRef) authority.FactsQuery {
	return authority.FactsQuery{Target: t}
}

func (a routesAuthz) Authorize(_ context.Context, _ authority.Chain, p authz.Permission, _ authority.TargetRef, _ authority.Facts) error {
	if (p == connections.ManagePermission || p == fleetsql.PermissionIssue || p == operation.PermApprove) && !a.s.runnerRefuses {
		return nil
	}
	return errors.New("not granted")
}

// routesRefs stands in for the sealed adapter: it knows which tenant's reference is bound to which
// connection, and fail makes it refuse after the connection row is written.
type routesRefs struct {
	owner map[string]string // tenant/reference -> connection
	fail  error
}

func (r *routesRefs) BindCredential(ctx context.Context, st step.Step, c connection.ID, ref connection.CredentialID, gen bool) error {
	var tid string
	if err := st.Tx().QueryRow(ctx, `SELECT current_setting('app.tenant_id', true)`).Scan(&tid); err != nil {
		return err
	}
	if r.fail != nil {
		return r.fail
	}
	k := tid + "/" + string(ref)
	if o, known := r.owner[k]; (!known && !gen) || (known && o != string(c)) {
		return connection.ErrCredentialUnusable
	}
	r.owner[k] = string(c)
	return nil
}

type routesHook struct{ fail error }

func (h *routesHook) ConnectionActivated(context.Context, store.Tx, tenant.ID, connection.Connection, authority.Chain) error {
	return h.fail
}

type routesEnv struct {
	d     *storetest.Database
	db    *store.DB
	reg   *connection.Registry
	a, b  tenant.ID
	ports *routesPorts
	refs  *routesRefs
	conn  *routesConnector
	hook  *routesHook
	rec   *routesAudit
	api   http.Handler

	runner *operation.Runner
	probe  *routesProbe
	gate   *routesGate
}

func newRoutesEnv(t *testing.T, s *storetest.Server) *routesEnv {
	t.Helper()
	d := s.NewMigratedDatabase(t)
	e := &routesEnv{d: d, a: tenanttest.Seed(t, d.ExecOwner, "A"), b: tenanttest.Seed(t, d.ExecOwner, "B"),
		refs: &routesRefs{owner: map[string]string{}}, conn: &routesConnector{res: routesPass()},
		hook: &routesHook{}, rec: &routesAudit{}, probe: &routesProbe{}, gate: &routesGate{}}
	db, err := store.Open(context.Background(), store.Config{DSN: d.AppDSN()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	e.db, e.reg = db, connection.NewRegistry(db)
	e.ports = &routesPorts{p: apihost.Principal{ID: "admin", Tenant: e.a.String(), Kind: apihost.KindSession, SessionID: "sess"},
		permitted: true, steppedUp: true, handlerStepped: true}
	act, err := connections.CreateConnectionAction(e.refs)
	if err != nil {
		t.Fatal(err)
	}
	tokenAct, err := connections.ConnectorTokenAction()
	if err != nil {
		t.Fatal(err)
	}
	setRoots, err := connections.UpdateManagedRootsAction()
	if err != nil {
		t.Fatal(err)
	}
	restoreRoots, err := connections.RestoreManagedRootsAction()
	if err != nil {
		t.Fatal(err)
	}
	areg, err := operation.NewRegistry(act, tokenAct, setRoots, restoreRoots)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := operation.NewRunner(operation.Config{SecretAttr: secretattr.IsStatic, DB: db, Audit: e.rec, PlatformAudit: e.rec,
		Authz: routesAuthz{e.ports}, Registry: areg,
		Gate: e.gate, Provenance: routesProvenance{}})
	if err != nil {
		t.Fatal(err)
	}
	svc, err := connection.NewService(e.reg, e.conn, e.rec, connection.WithActivationHook(e.hook))
	if err != nil {
		t.Fatal(err)
	}
	late := &connection.LateService{}
	late.Bind(svc)
	h := &connections.AttestHandlers{Registry: e.reg, Lifecycle: late, Inventory: inventory.NewReader(db, nil),
		Runner: runner, StepUp: routesHandlerStepUp{e.ports}, Roots: e.probe}
	e.runner = runner
	doc, err := apihost.LoadDocument()
	if err != nil {
		t.Fatal(err)
	}
	pol, err := apihost.LoadPolicy()
	if err != nil {
		t.Fatal(err)
	}
	var cat apihost.Permissions
	for _, op := range doc.Operations() {
		if op.Permission != "" && !slices.Contains(cat, op.Permission) {
			cat = append(cat, op.Permission)
		}
	}
	e.api, err = apihost.Build(doc, []apihost.TagHandlers{h.Bind()}, pol, cat,
		apihost.Ports{Authn: e.ports, Authz: e.ports, Limits: e.ports, StepUp: e.ports})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

type routesAnswer struct {
	code int
	raw  string
	body map[string]any
	op   string // ActiveDIQ-Operation-Id
}

func (e *routesEnv) do(t *testing.T, method, path, key, body string) routesAnswer {
	t.Helper()
	r := httptest.NewRequest(method, "/api/v1/connections"+path, strings.NewReader(body))
	r.RemoteAddr = "203.0.113.7:4444"
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	if key != "" {
		r.Header.Set("Idempotency-Key", key)
	}
	w := httptest.NewRecorder()
	e.api.ServeHTTP(w, r)
	out := routesAnswer{code: w.Code, raw: w.Body.String(), op: w.Header().Get("ActiveDIQ-Operation-Id")}
	if err := json.Unmarshal(w.Body.Bytes(), &out.body); err != nil {
		t.Fatalf("%s %s: %d, not JSON: %q", method, path, w.Code, out.raw)
	}
	return out
}

func (a routesAnswer) str(k string) string { s, _ := a.body[k].(string); return s }

func (a routesAnswer) object(k string) routesAnswer {
	m, _ := a.body[k].(map[string]any)
	return routesAnswer{code: a.code, raw: a.raw, body: m}
}

func (a routesAnswer) want(t *testing.T, code int) routesAnswer {
	t.Helper()
	if a.code != code {
		t.Fatalf("status %d, want %d: %s", a.code, code, a.raw)
	}
	return a
}

const routesBody = `{"kind":"ad_forest","displayName":"corp.example.com","transport":"ldaps"}`

func routesKey(n int) string { return fmt.Sprintf("routes-test-key-%08d", n) }

func (e *routesEnv) create(t *testing.T, n int) string {
	t.Helper()
	return e.do(t, "POST", "", routesKey(n), routesBody).want(t, 201).str("id")
}

func (e *routesEnv) wantRows(t *testing.T, n int) {
	t.Helper()
	cs, err := e.reg.List(context.Background(), e.a, true)
	if err != nil || len(cs) != n {
		t.Fatalf("%d connections (%v), want %d", len(cs), err, n)
	}
}

func (e *routesEnv) state(t *testing.T, id string) connection.State {
	t.Helper()
	c, err := e.reg.Get(context.Background(), e.a, connection.ID(id))
	if err != nil {
		t.Fatal(err)
	}
	return c.State
}

func routesRun(t *testing.T, f func(*testing.T, *routesEnv)) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) { f(t, newRoutesEnv(t, s)) })
}

func TestCreateConnection201(t *testing.T) {
	routesRun(t, func(t *testing.T, e *routesEnv) {
		a := e.do(t, "POST", "", routesKey(1), routesBody).want(t, 201)
		if a.str("state") != "draft" || a.str("kind") != "ad_forest" || a.str("id") == "" {
			t.Fatalf("created %s", a.raw)
		}
		got := e.do(t, "GET", "/"+a.str("id"), "", "").want(t, 200)
		if got.str("displayName") != "corp.example.com" || got.str("credentialId") != a.str("credentialId") {
			t.Fatalf("read back %s", got.raw)
		}
		if !slices.ContainsFunc(e.rec.evs, func(ev audit.Event) bool { return ev.Kind == connections.AuditConnectionCreated }) {
			t.Fatal("no connection.created audit event")
		}
		e.wantRows(t, 1)
	})
}

func TestCreateConnectionIdempotent(t *testing.T) {
	routesRun(t, func(t *testing.T, e *routesEnv) {
		first := e.do(t, "POST", "", routesKey(1), routesBody).want(t, 201)
		events := len(e.rec.evs)
		again := e.do(t, "POST", "", routesKey(1), routesBody).want(t, 201)
		if again.raw != first.raw || len(e.rec.evs) != events {
			t.Fatalf("a replay changed something: %s then %s", first.raw, again.raw)
		}
		e.wantRows(t, 1)
		for _, other := range []string{
			`{"kind":"ad_forest","displayName":"another","transport":"ldaps"}`,
			`{"kind":"ad_forest","displayName":"corp.example.com","transport":"starttls"}`,
			// naming the generated reference is a different body from omitting it
			`{"kind":"ad_forest","displayName":"corp.example.com","transport":"ldaps","credentialId":"` + first.str("credentialId") + `"}`,
		} {
			e.do(t, "POST", "", routesKey(1), other).want(t, 422)
		}
		e.wantRows(t, 1)

		// Another administrator using the same key gets an object of their own, never the first one's.
		e.ports.p.ID = "other-admin"
		if o := e.do(t, "POST", "", routesKey(1), routesBody).want(t, 201); o.str("id") == first.str("id") {
			t.Fatal("a key replayed another requester's connection")
		}
		// So does the same name in another tenant.
		e.ports.p.ID, e.ports.p.Tenant = "admin", e.b.String()
		if o := e.do(t, "POST", "", routesKey(1), routesBody).want(t, 201); o.str("id") == first.str("id") {
			t.Fatal("a key replayed another tenant's connection")
		}
	})
}

func TestCreateConnectionGeneratesReference(t *testing.T) {
	routesRun(t, func(t *testing.T, e *routesEnv) {
		a := e.do(t, "POST", "", routesKey(1), routesBody).want(t, 201)
		if got := e.refs.owner[e.a.String()+"/"+a.str("credentialId")]; got != a.str("id") {
			t.Fatalf("the generated reference is bound to %q: %s", got, a.raw)
		}
		if strings.Contains(strings.ToLower(a.raw), "secret") {
			t.Fatalf("a secret field in %s", a.raw)
		}
		// An Entra tenant has no connector-local reference to fall back on.
		e.do(t, "POST", "", routesKey(2), `{"kind":"entra_tenant","displayName":"contoso"}`).want(t, 400)
		e.wantRows(t, 1)
	})
}

func TestCreateConnectionUnknownCredential400(t *testing.T) {
	routesRun(t, func(t *testing.T, e *routesEnv) {
		with := func(cred string) string {
			return `{"kind":"ad_forest","displayName":"second","transport":"ldaps","credentialId":"` + cred + `"}`
		}
		bound := e.do(t, "POST", "", routesKey(1), routesBody).want(t, 201).str("credentialId")
		// Another tenant's reference is as unknown as one that never existed.
		e.ports.p.Tenant = e.b.String()
		foreign := e.do(t, "POST", "", routesKey(2), routesBody).want(t, 201).str("credentialId")
		e.ports.p.Tenant = e.a.String()
		for i, cred := range []string{"99999999-9999-4999-8999-999999999999", bound, foreign} {
			a := e.do(t, "POST", "", routesKey(10+i), with(cred)).want(t, 400)
			if !strings.Contains(a.raw, "/credentialId") {
				t.Fatalf("no per-field error: %s", a.raw)
			}
		}
		e.wantRows(t, 1)
	})
}

func TestCreateConnectionRollsBackWithItsReference(t *testing.T) {
	routesRun(t, func(t *testing.T, e *routesEnv) {
		e.refs.fail = errors.New("the reference cannot be written")
		e.do(t, "POST", "", routesKey(1), routesBody).want(t, 500)
		e.wantRows(t, 0)
		// The key is not burnt by a failure that wrote nothing.
		e.refs.fail = nil
		e.create(t, 1)
		e.wantRows(t, 1)
	})
}

func TestCreateConnectionGuards(t *testing.T) {
	routesRun(t, func(t *testing.T, e *routesEnv) {
		refused := func(name string, code int) {
			t.Helper()
			a := e.do(t, "POST", "", routesKey(1), routesBody)
			if a.code != code {
				t.Fatalf("%s: %d, want %d: %s", name, a.code, code, a.raw)
			}
			e.wantRows(t, 0)
		}
		e.ports.steppedUp = false
		refused("no step-up at the host", 401)
		e.ports.steppedUp, e.ports.handlerStepped = true, false
		refused("no step-up at the handler", 401)
		e.ports.handlerStepped, e.ports.permitted = true, false
		refused("no permission at the host", 403)
		e.ports.permitted, e.ports.runnerRefuses = true, true
		refused("no permission at the runner", 403)
		e.ports.runnerRefuses, e.ports.p.Kind = false, apihost.KindToken
		refused("an API token", 403)
	})
}

func TestGetConnectionCrossTenant404(t *testing.T) {
	routesRun(t, func(t *testing.T, e *routesEnv) {
		id := e.create(t, 1)
		e.ports.p.Tenant = e.b.String()
		shape := func(a routesAnswer) string {
			delete(a.body, "traceId")
			delete(a.body, "instance")
			b, _ := json.Marshal(a.body)
			return string(b)
		}
		missing := "99999999-9999-4999-8999-999999999999"
		for _, c := range []struct{ method, suffix, key string }{
			{"GET", "", ""}, {"POST", "/verify", routesKey(2)}, {"POST", "/activate", routesKey(3)},
		} {
			other := e.do(t, c.method, "/"+id+c.suffix, c.key, "").want(t, 404)
			none := e.do(t, c.method, "/"+missing+c.suffix, c.key, "").want(t, 404)
			if shape(other) != shape(none) {
				t.Fatalf("%s %s tells them apart: %s / %s", c.method, c.suffix, other.raw, none.raw)
			}
		}
		if e.conn.calls != 0 {
			t.Fatal("the connector was asked about another tenant's connection")
		}
	})
}

func TestVerifyConnectionRecordsAndStaysDraft(t *testing.T) {
	routesRun(t, func(t *testing.T, e *routesEnv) {
		id := e.create(t, 1)
		a := e.do(t, "POST", "/"+id+"/verify", routesKey(2), "").want(t, 200)
		if a.object("connection").str("state") != "draft" || a.object("verification").str("kind") != "onboarding" {
			t.Fatalf("verify %s", a.raw)
		}
		again := e.do(t, "POST", "/"+id+"/verify", routesKey(2), "").want(t, 200)
		if again.object("verification").str("id") != a.object("verification").str("id") || e.conn.calls != 1 {
			t.Fatalf("a replay ran again (%d calls): %s", e.conn.calls, again.raw)
		}
	})
}

func TestActivateFresh(t *testing.T) {
	routesRun(t, func(t *testing.T, e *routesEnv) {
		id := e.create(t, 1)
		v := e.do(t, "POST", "/"+id+"/verify", routesKey(2), "").want(t, 200).object("verification").str("id")
		a := e.do(t, "POST", "/"+id+"/activate", routesKey(3), "").want(t, 200)
		if a.object("connection").str("state") != "active" || a.object("verification").str("id") != v || e.conn.calls != 1 {
			t.Fatalf("activate (%d calls): %s", e.conn.calls, a.raw)
		}
		h := e.do(t, "GET", "/health", "", "").want(t, 200)
		if items, _ := h.body["items"].([]any); len(items) != 1 || !strings.Contains(h.raw, id) {
			t.Fatalf("health %s", h.raw)
		}
	})
}

func TestActivateStaleReverifies(t *testing.T) {
	routesRun(t, func(t *testing.T, e *routesEnv) {
		id := e.create(t, 1)
		old := e.do(t, "POST", "/"+id+"/verify", routesKey(2), "").want(t, 200).object("verification").str("id")
		if h := e.do(t, "GET", "/health", "", "").want(t, 200); strings.Contains(h.raw, id) {
			t.Fatalf("a draft has a health row: %s", h.raw)
		}
		// The owner ages the run beyond the window (the append-only trigger is off for it).
		if err := e.d.ExecOwner(context.Background(), `
			ALTER TABLE public.connection_verifications DISABLE TRIGGER connection_verifications_append_only;
			ALTER TABLE public.connection_verifications NO FORCE ROW LEVEL SECURITY;
			UPDATE public.connection_verifications SET started_at = started_at - interval '1 hour', completed_at = completed_at - interval '1 hour';
			ALTER TABLE public.connection_verifications FORCE ROW LEVEL SECURITY;
			ALTER TABLE public.connection_verifications ENABLE TRIGGER connection_verifications_append_only;`); err != nil {
			t.Fatal(err)
		}
		a := e.do(t, "POST", "/"+id+"/activate", routesKey(3), "").want(t, 200)
		run := a.object("verification")
		if run.str("id") == old || run.str("kind") != "activation" || e.conn.calls != 2 {
			t.Fatalf("a stale run activated (%d calls): %s", e.conn.calls, a.raw)
		}
		again := e.do(t, "POST", "/"+id+"/activate", routesKey(3), "").want(t, 200)
		if again.object("verification").str("id") != run.str("id") || e.conn.calls != 2 {
			t.Fatalf("a replay ran again (%d calls): %s", e.conn.calls, again.raw)
		}
	})
}

func TestActivateRefused(t *testing.T) {
	routesRun(t, func(t *testing.T, e *routesEnv) {
		id := e.create(t, 1)
		e.conn.res = connection.VerifyResult{DirectoryIdentity: routesForest, CheckListVersion: 1, Verdict: connection.VerdictRefused,
			Outcomes: map[connection.Check]connection.Outcome{"V1": connection.OutcomePass, "V5": connection.OutcomePass,
				"V7": connection.OutcomeFail, "V8": connection.OutcomePass},
			Findings: []connection.Finding{{Check: "V7", Code: "over.tier0_group", Kind: connection.FindingExcessiveRight,
				Severity: connection.SeverityBlock, Fingerprint: strings.Repeat("a", 64)}}}
		for range 2 { // the second is the replay
			a := e.do(t, "POST", "/"+id+"/activate", routesKey(2), "").want(t, 409)
			if !strings.Contains(a.raw, "/checks/V7") || !strings.Contains(a.raw, "over.tier0_group") {
				t.Fatalf("no check codes: %s", a.raw)
			}
			if st := e.state(t, id); st != connection.StateDraft || e.conn.calls != 1 {
				t.Fatalf("state %s after %d calls", st, e.conn.calls)
			}
		}
	})
}

// The trap: a run commits draft -> verifying before it is settled, so a hook refusal must not strand it.
func TestActivateHookDenied403(t *testing.T) {
	routesRun(t, func(t *testing.T, e *routesEnv) {
		id := e.create(t, 1)
		e.hook.fail = &connection.ActivationDeniedError{Privilege: "objects.read"}
		a := e.do(t, "POST", "/"+id+"/activate", routesKey(2), "").want(t, 403)
		if !strings.Contains(a.raw, "objects.read") || e.state(t, id) != connection.StateDraft {
			t.Fatalf("state %s: %s", e.state(t, id), a.raw)
		}
		e.hook.fail = nil
		e.do(t, "POST", "/"+id+"/activate", routesKey(3), "").want(t, 200)
	})
}

func TestActivateNeedsStepUp(t *testing.T) {
	routesRun(t, func(t *testing.T, e *routesEnv) {
		id := e.create(t, 1)
		e.ports.handlerStepped = false
		e.do(t, "POST", "/"+id+"/activate", routesKey(2), "").want(t, 401)
		if e.state(t, id) != connection.StateDraft || e.conn.calls != 0 {
			t.Fatal("activation ran without a step-up")
		}
	})
}

func TestActivateEditedRole409(t *testing.T) {
	routesRun(t, func(t *testing.T, e *routesEnv) {
		id := e.create(t, 1)
		e.hook.fail = &connection.ActivationRoleError{Role: "console-directory-reader"}
		a := e.do(t, "POST", "/"+id+"/activate", routesKey(2), "").want(t, 409)
		if !strings.Contains(a.raw, "activation_role_changed") || e.state(t, id) != connection.StateDraft {
			t.Fatalf("state %s: %s", e.state(t, id), a.raw)
		}
	})
}
