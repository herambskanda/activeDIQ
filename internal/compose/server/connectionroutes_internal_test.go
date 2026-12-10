package server

// The connection routes (M2a-F3 S1) through the real API host, operation runner, registry, lifecycle
// service and sealed credential store. Only the ports (session, permission, step-up) and the connector
// are fakes. It lives here because the credential adapter is the one importer of `sealed` besides the
// connector.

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

	"github.com/skenzeriq/activediq/internal/connector/credential/sealed"
	"github.com/skenzeriq/activediq/internal/directory/attr/secretattr"
	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/modules/connections"
	"github.com/skenzeriq/activediq/internal/platform/apihost"
	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/authz"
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
}

func (c *routesConnector) VerifyConnection(context.Context, connection.VerifyRequest) (connection.VerifyResult, error) {
	c.calls++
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
	if p == connections.ManagePermission && !a.s.runnerRefuses {
		return nil
	}
	return errors.New("not granted")
}

// routesRefs runs the real adapter and then fails, to prove both rows roll back with it.
type routesRefs struct {
	real connection.CredentialRefs
	fail error
}

func (r *routesRefs) BindCredential(ctx context.Context, st step.Step, tid tenant.ID, c connection.ID, ref connection.CredentialID, gen bool) error {
	if err := r.real.BindCredential(ctx, st, tid, c, ref, gen); err != nil {
		return err
	}
	return r.fail
}

type routesHook struct{ fail error }

func (h *routesHook) ConnectionActivated(context.Context, store.Tx, tenant.ID, connection.Connection) error {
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
}

func newRoutesEnv(t *testing.T, s *storetest.Server) *routesEnv {
	t.Helper()
	d := s.NewMigratedDatabase(t)
	e := &routesEnv{d: d, a: tenanttest.Seed(t, d.ExecOwner, "A"), b: tenanttest.Seed(t, d.ExecOwner, "B"),
		refs: &routesRefs{real: credentialRefs{&sealed.Store{}}}, conn: &routesConnector{res: routesPass()},
		hook: &routesHook{}, rec: &routesAudit{}}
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
	areg, err := operation.NewRegistry(act)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := operation.NewRunner(operation.Config{SecretAttr: secretattr.IsStatic, DB: db, Audit: e.rec, PlatformAudit: e.rec,
		Authz: routesAuthz{e.ports}, Registry: areg})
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
		Runner: runner, StepUp: routesHandlerStepUp{e.ports}}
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
	out := routesAnswer{code: w.Code, raw: w.Body.String()}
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

func (e *routesEnv) count(t *testing.T, tid tenant.ID, table string) (n int) {
	t.Helper()
	q := map[string]string{
		"connections": `SELECT count(*) FROM public.connections`,
		"credentials": `SELECT count(*) FROM public.directory_credentials`,
	}[table]
	if err := e.db.WithTenant(context.Background(), tid, func(ctx context.Context, tx store.Tx) error {
		return tx.QueryRow(ctx, q).Scan(&n)
	}); err != nil {
		t.Fatal(err)
	}
	return n
}

func (e *routesEnv) wantRows(t *testing.T, n int) {
	t.Helper()
	if c, r := e.count(t, e.a, "connections"), e.count(t, e.a, "credentials"); c != n || r != n {
		t.Fatalf("%d connections and %d credential rows, want %d of each", c, r, n)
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
		var kind, state, bound string
		var noSecret bool
		if err := e.db.WithTenant(context.Background(), e.a, func(ctx context.Context, tx store.Tx) error {
			return tx.QueryRow(ctx, `SELECT kind, state, connection_id::text, sealed_secret IS NULL AND key_version IS NULL
				FROM public.directory_credentials WHERE id = $1::uuid`, a.str("credentialId")).Scan(&kind, &state, &bound, &noSecret)
		}); err != nil {
			t.Fatal(err)
		}
		if kind != "connector_local" || state != "pending" || bound != a.str("id") || !noSecret {
			t.Fatalf("reference %s %s bound to %s, no secret %v", kind, state, bound, noSecret)
		}
		if strings.Contains(strings.ToLower(a.raw), "secret") {
			t.Fatalf("a secret field in %s", a.raw)
		}
		// Tenant ownership: the other tenant sees neither row.
		if c, r := e.count(t, e.b, "connections"), e.count(t, e.b, "credentials"); c != 0 || r != 0 {
			t.Fatalf("tenant B sees %d connections and %d references", c, r)
		}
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

func TestCreateConnectionReferenceRollsBack(t *testing.T) {
	routesRun(t, func(t *testing.T, e *routesEnv) {
		e.refs.fail = errors.New("fails after both rows are written")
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
