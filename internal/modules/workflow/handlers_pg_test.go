package workflow

import (
	"context"
	"encoding/base64"
	jsonv2 "encoding/json/v2"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/modules/workflow/api"
	"github.com/skenzeriq/activediq/internal/modules/workflow/requests"
	"github.com/skenzeriq/activediq/internal/modules/workflow/store"
	"github.com/skenzeriq/activediq/internal/platform/apihost"
	"github.com/skenzeriq/activediq/internal/platform/apihost/apitest"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
	dbstore "github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
	"github.com/skenzeriq/activediq/internal/platform/tenant/tenanttest"
)

func TestMain(m *testing.M) { os.Exit(storetest.Main(m)) }

// Accounts of the fixture. mine: alice is the requester, bob the current and carol the former assignee.
// hidden: dave's Request assigned to erin, which none of the three is a party to.
const (
	alice = "00000000-0000-4000-8000-00000000000a"
	bob   = "00000000-0000-4000-8000-00000000000b"
	carol = "00000000-0000-4000-8000-00000000000c"
	dave  = "00000000-0000-4000-8000-00000000000d"
	erin  = "00000000-0000-4000-8000-00000000000e"
	eve   = "00000000-0000-4000-8000-00000000000f" // party to nothing
	admin = "00000000-0000-4000-8000-0000000000aa" // holds workflow.admin
)

const testSession = "s"

// ports fakes the console session (our own seam): the X-Test-User header names the signed-in account.
// It also fakes the permission check: only admin holds workflow.admin.
type ports struct{ tenant string }

func (p ports) Authenticate(r *http.Request) (apihost.Principal, error) {
	kind := apihost.KindSession
	if r.Header.Get("X-Test-Token") != "" {
		kind = apihost.KindToken
	}
	return apihost.Principal{ID: r.Header.Get("X-Test-User"), Tenant: p.tenant, Kind: kind, SessionID: testSession, CSRF: "c"}, nil
}
func (ports) CheckCSRF(*http.Request, apihost.Principal) error { return nil }
func (ports) Allow(context.Context, apihost.Principal, string, string) (bool, error) {
	return true, nil
}
func (ports) AllowIP(context.Context, string, string) (apihost.Decision, error) {
	return apihost.Decision{Allowed: true}, nil
}
func (ports) AllowPrincipal(context.Context, string, apihost.Principal) (apihost.Decision, error) {
	return apihost.Decision{Allowed: true}, nil
}
func (ports) Fresh(context.Context, apihost.Principal) (bool, error) { return true, nil }

// fakeAuthz takes admin's grant away once revoked is set and true.
type fakeAuthz struct{ revoked *bool }

func (fakeAuthz) FactsQuery(authority.Chain, authz.Permission, authority.TargetRef) authority.FactsQuery {
	var q authority.FactsQuery
	return q
}
func (f fakeAuthz) Authorize(_ context.Context, c authority.Chain, perm authz.Permission, _ authority.TargetRef, _ authority.Facts) error {
	if perm == AdminPermission && string(c.Requester.ID) == admin && (f.revoked == nil || !*f.revoked) {
		return nil
	}
	return rbac.ErrDenied
}

type rig struct {
	t       *testing.T
	db      *dbstore.DB
	a, b    tenant.ID
	srv     *apihost.Server // tenant a
	srvB    *apihost.Server // tenant b
	mine    string
	hidden  string
	foreign string // a Request of tenant b
}

func newRig(t *testing.T, s *storetest.Server) *rig {
	t.Helper()
	d := s.NewMigratedDatabase(t)
	r := &rig{t: t, a: tenanttest.Seed(t, d.ExecOwner, "A"), b: tenanttest.Seed(t, d.ExecOwner, "B")}
	db, err := dbstore.Open(context.Background(), dbstore.Config{DSN: d.AppDSN()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	r.db = db
	doc, err := apihost.LoadDocument()
	if err != nil {
		t.Fatal(err)
	}
	pol, err := apihost.LoadPolicy()
	if err != nil {
		t.Fatal(err)
	}
	build := func(tid tenant.ID) *apihost.Server {
		p := ports{tenant: tid.String()}
		srv, err := apihost.Build(doc, []apihost.TagHandlers{api.Bind(&Handlers{DB: db, Authz: fakeAuthz{}})}, pol,
			apitest.Catalogue(doc), apihost.Ports{Authn: p, Authz: p, Limits: p, StepUp: p})
		if err != nil {
			t.Fatal(err)
		}
		return srv
	}
	r.srv, r.srvB = build(r.a), build(r.b)
	r.setSwitch(r.a, true)
	r.setSwitch(r.b, true)
	r.mine = r.request(r.a, "test.visible", "normal", alice, carol)
	r.must(r.a, func(ctx context.Context, tx dbstore.Tx) error {
		return store.SetAssignees(ctx, tx, r.a.String(), r.mine, 2, []string{bob}, nil)
	})
	r.hidden = r.request(r.a, "test.secret", "urgent", dave, erin)
	r.foreign = r.request(r.b, "test.foreign", "urgent", alice, bob)
	return r
}

func (r *rig) must(tid tenant.ID, f func(ctx context.Context, tx dbstore.Tx) error) {
	r.t.Helper()
	if err := r.db.WithTenant(context.Background(), tid, f); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) exec(tid tenant.ID, q string, args ...any) {
	r.t.Helper()
	r.must(tid, func(ctx context.Context, tx dbstore.Tx) error {
		_, err := tx.Exec(ctx, q, args...)
		return err
	})
}

func (r *rig) setSwitch(tid tenant.ID, on bool) {
	r.t.Helper()
	r.exec(tid, `INSERT INTO public.workflow_settings (tenant_id, workflow_enabled) VALUES ($1::uuid, $2)
  ON CONFLICT (tenant_id) DO UPDATE SET workflow_enabled = $2`, tid.String(), on)
}

// request seeds an Operation and the Request in_approval that wraps it.
func (r *rig) request(tid tenant.ID, action, priority, requester string, assignees ...string) string {
	r.t.Helper()
	op, id := tenanttest.NewID(r.t).String(), tenanttest.NewID(r.t).String()
	r.exec(tid, `INSERT INTO public.operations (tenant_id, id, action_id, action_version, origin, requester_id, requester_kind, state)
  VALUES ($1::uuid, $2::uuid, $3, 1, 'workflow', $4, 'human', 'awaiting_approval')`, tid.String(), op, action, requester)
	r.must(tid, func(ctx context.Context, tx dbstore.Tx) error {
		_, _, err := store.Create(ctx, tx, tid.String(), store.NewRequest{ID: id, OperationID: op, ActionID: action, RequesterID: requester,
			DefinitionID: "builtin", DefinitionVersion: 1, Priority: priority, CurrentAssignees: assignees, PlanHash: fmt.Sprintf("%064x", 1)})
		if err != nil {
			return err
		}
		return store.MoveTo(ctx, tx, tid.String(), store.Move{ID: id, Version: 1, To: requests.StateInApproval, Stage: 1})
	})
	return id
}

// item seeds one planned item of a Request's operation with the given steps.
func (r *rig) item(requestID string, n int, state string, target authority.TargetRef, steps ...operation.StepPlan) {
	r.t.Helper()
	var op string
	r.must(r.a, func(ctx context.Context, tx dbstore.Tx) error {
		return tx.QueryRow(ctx, `SELECT operation_id::text FROM public.workflow_requests WHERE id = $1::uuid`, requestID).Scan(&op)
	})
	enc := func(v any) string {
		raw, err := jsonv2.Marshal(v)
		if err != nil {
			r.t.Fatal(err)
		}
		return string(raw)
	}
	r.exec(r.a, `INSERT INTO public.operation_items (tenant_id, operation_id, item_no, state, target)
  VALUES ($1::uuid, $2::uuid, $3, $4, $5::jsonb)`, r.a.String(), op, n, state, enc(target))
	for i, s := range steps {
		r.exec(r.a, `INSERT INTO public.operation_steps (tenant_id, operation_id, item_no, step_no, state, plan, digest)
  VALUES ($1::uuid, $2::uuid, $3, $4, 'planned', $5::jsonb, $6)`, r.a.String(), op, n, i, enc(s), make([]byte, 32))
	}
}

func send(srv *apihost.Server, user, method, path, body string, hdr ...string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "/api/v1"+path, strings.NewReader(body))
	req.RemoteAddr = "203.0.113.7:4444"
	req.Header.Set("X-Test-User", user)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	return w
}

func (r *rig) get(user, path string) *httptest.ResponseRecorder {
	return send(r.srv, user, "GET", path, "")
}

type page struct {
	Items      []map[string]any `json:"items"`
	Kinds      []map[string]any `json:"kinds"`
	Total      int              `json:"total"`
	NextCursor *string          `json:"nextCursor"`
}

func (r *rig) decode(w *httptest.ResponseRecorder, v any) {
	r.t.Helper()
	if w.Code != 200 {
		r.t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	if err := jsonv2.Unmarshal(w.Body.Bytes(), v); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) list(user, query string) page {
	r.t.Helper()
	var p page
	r.decode(r.get(user, "/requests?"+query), &p)
	return p
}

func idsOf(p page) []string {
	var out []string
	for _, it := range p.Items {
		out = append(out, fmt.Sprint(it["requestId"]))
	}
	slices.Sort(out)
	return out
}

// comparable drops what legitimately differs between two identical refusals: the trace id and the
// requested id where the problem echoes the path.
func comparable(w *httptest.ResponseRecorder, id string) string {
	var m map[string]any
	if err := jsonv2.Unmarshal(w.Body.Bytes(), &m); err != nil {
		return w.Body.String()
	}
	delete(m, "traceId")
	raw, _ := jsonv2.Marshal(m, jsonv2.Deterministic(true))
	return fmt.Sprintf("%d %s %s", w.Code, w.Header().Get("Content-Type"), strings.ReplaceAll(string(raw), id, "ID"))
}

// A list row says how a closed Request ended, and says nothing while it is open.
func TestListRowsCarryTheOutcome(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		r := newRig(t, s)
		if got, ok := r.list(alice, "box=mine").Items[0]["outcome"]; ok {
			t.Errorf("open request: outcome %v", got)
		}
		r.must(r.a, func(ctx context.Context, tx dbstore.Tx) error {
			return store.MoveTo(ctx, tx, r.a.String(), store.Move{ID: r.mine, Version: 2, To: requests.StateClosed, Outcome: requests.OutcomePartial, Stage: 1})
		})
		if got := r.list(alice, "box=mine").Items[0]["outcome"]; got != "partial" {
			t.Errorf("closed request: outcome %v, want partial", got)
		}
	})
}

// FR-25: a Request the caller is not a party to answers exactly as a missing id does.
func TestReadRequestNonPartyIsMissing(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		r := newRig(t, s)
		missing := tenanttest.NewID(t).String()
		for _, suffix := range []string{"", "/items"} {
			for _, c := range []struct{ user, id string }{
				{eve, r.mine}, {eve, r.hidden}, {alice, r.hidden}, {bob, r.hidden}, {alice, r.foreign}, {admin, r.foreign},
			} {
				got := comparable(r.get(c.user, "/requests/"+c.id+suffix), c.id)
				want := comparable(r.get(c.user, "/requests/"+missing+suffix), missing)
				if got != want || !strings.HasPrefix(got, "404 ") {
					t.Errorf("%s reading %s%s: %s, a missing id answers %s", c.user, c.id, suffix, got, want)
				}
			}
			for _, user := range []string{alice, bob, carol, admin} {
				if w := r.get(user, "/requests/"+r.mine+suffix); w.Code != 200 {
					t.Errorf("party %s%s: %d %s", user, suffix, w.Code, w.Body)
				}
			}
		}
		// The other tenant's account of the same id reads its own Request only.
		if w := send(r.srvB, alice, "GET", "/requests/"+r.mine, ""); w.Code != 404 {
			t.Errorf("tenant b reading tenant a: %d %s", w.Code, w.Body)
		}
		if w := send(r.srv, alice, "GET", "/requests/"+r.mine, "", "X-Test-Token", "1"); w.Code != 403 {
			t.Errorf("token principal: %d %s", w.Code, w.Body)
		}
	})
}

// Items, total, kinds and counts never include what the caller cannot see, whatever is asked for.
func TestListAndCountsShowOnlyOwnRequests(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		r := newRig(t, s)
		// Both Requests are approved, which the "running" state filter matches.
		r.must(r.a, func(ctx context.Context, tx dbstore.Tx) error {
			return store.MoveTo(ctx, tx, r.a.String(), store.Move{ID: r.hidden, Version: 2, To: requests.StateApproved, Stage: 1})
		})
		queries := []string{"", "state=running", "state=approved", "state=in_approval", "priority=urgent", "priority=normal",
			"kind=test.secret", "kind=test.visible", "kind=test.foreign", "q=secret", "q=test", "q=R-0002", "q=R-",
			"sort=number", "sort=-number", "sort=kind", "sort=state", "sort=-submitted", "limit=1"}
		check := func(user string, boxes []string, allowed []string) {
			for _, box := range boxes {
				for _, q := range queries {
					p := r.list(user, "box="+box+"&"+q)
					for _, id := range idsOf(p) {
						if !slices.Contains(allowed, id) {
							t.Errorf("%s box=%s %s: sees %s", user, box, q, id)
						}
					}
					if p.Total > len(allowed) || p.NextCursor != nil {
						t.Errorf("%s box=%s %s: total %d, next %v, may see %d", user, box, q, p.Total, p.NextCursor, len(allowed))
					}
					if p.Total != len(p.Items) {
						t.Errorf("%s box=%s %s: total %d over %d items", user, box, q, p.Total, len(p.Items))
					}
					for _, k := range p.Kinds {
						if len(allowed) == 0 || k["actionId"] != "test.visible" {
							t.Errorf("%s box=%s %s: kind %v leaks", user, box, q, k["actionId"])
						}
					}
				}
			}
		}
		check(alice, []string{"mine", "to-approve"}, []string{r.mine})
		check(bob, []string{"mine", "to-approve"}, []string{r.mine})
		check(carol, []string{"mine", "to-approve"}, []string{r.mine}) // former assignee: no box lists it
		check(eve, []string{"mine", "to-approve"}, nil)

		// Positive controls, so the emptiness above means something.
		for _, c := range []struct {
			user, query string
			want        []string
		}{
			{alice, "box=mine", []string{r.mine}},
			{bob, "box=to-approve", []string{r.mine}},
			{carol, "box=mine", nil},
			{carol, "box=to-approve", nil},
			{admin, "box=all&q=secret", []string{r.hidden}},
			{admin, "box=all&state=running", []string{r.hidden}},
			{admin, "box=all&kind=test.foreign", nil},
		} {
			p := r.list(c.user, c.query)
			if got := idsOf(p); !slices.Equal(got, c.want) || p.Total != len(c.want) {
				t.Errorf("%s %s: %v total %d, want %v", c.user, c.query, got, p.Total, c.want)
			}
		}
		if p := r.list(admin, "box=all"); p.Total != 2 || len(p.Kinds) != 2 {
			t.Errorf("admin all: %+v", p)
		}

		for user, want := range map[string]string{
			alice: `{"attention":0,"mine":1,"toApprove":0}`,
			bob:   `{"attention":0,"mine":0,"toApprove":1}`,
			carol: `{"attention":0,"mine":0,"toApprove":0}`,
			eve:   `{"attention":0,"mine":0,"toApprove":0}`,
			admin: `{"all":2,"attention":0,"mine":0,"toApprove":0}`,
		} {
			var m map[string]any
			r.decode(r.get(user, "/requests/counts"), &m)
			got, err := jsonv2.Marshal(m, jsonv2.Deterministic(true))
			if err != nil || string(got) != want {
				t.Errorf("%s counts: %s %v, want %s", user, got, err, want)
			}
		}

		for _, user := range []string{alice, bob, eve} {
			for _, q := range []string{"box=all", "box=all&state=running", "box=all&q=secret", "box=all&kind=test.secret"} {
				w := r.get(user, "/requests?"+q)
				if w.Code != 403 || strings.Contains(w.Body.String(), "test.") || strings.Contains(w.Body.String(), r.hidden) {
					t.Errorf("%s %s: %d %s", user, q, w.Code, w.Body)
				}
			}
			if w := r.get(user, "/workflow/settings"); w.Code != 403 {
				t.Errorf("%s settings: %d %s", user, w.Code, w.Body)
			}
		}
	})
}

// A cursor is a position only: replayed by another caller or under another filter it shows nothing the
// caller could not list, and under another sort it is refused.
func TestCursorsDoNotLeak(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		r := newRig(t, s)
		second := r.request(r.a, "test.secret", "normal", dave, erin)
		own := r.request(r.a, "test.visible", "normal", alice, bob)

		p := r.list(admin, "box=all&sort=number&limit=1")
		if p.NextCursor == nil || p.Total != 4 {
			t.Fatalf("admin page: %+v", p)
		}
		cur := url.QueryEscape(*p.NextCursor)
		for _, c := range []struct {
			user, query string
			allowed     []string
		}{
			{alice, "box=mine&sort=number", []string{r.mine, own}},
			{alice, "box=mine&sort=number&kind=test.secret", nil},
			{bob, "box=to-approve&sort=number&q=secret", nil},
			{eve, "box=mine&sort=number", nil},
		} {
			got := r.list(c.user, c.query+"&cursor="+cur)
			for _, id := range idsOf(got) {
				if !slices.Contains(c.allowed, id) || id == second || id == r.hidden {
					t.Errorf("%s %s with the admin's cursor sees %s", c.user, c.query, id)
				}
			}
			if got.Total > len(c.allowed) {
				t.Errorf("%s %s with the admin's cursor: total %d", c.user, c.query, got.Total)
			}
		}
		if w := r.get(alice, "/requests?box=all&sort=number&cursor="+cur); w.Code != 403 {
			t.Errorf("all box with a cursor: %d %s", w.Code, w.Body)
		}
		for _, q := range []string{"box=mine&cursor=" + cur, "box=mine&sort=-number&cursor=" + cur, "box=mine&cursor=not-a-cursor"} {
			if w := r.get(alice, "/requests?"+q); w.Code != 400 && w.Code != 422 || !strings.Contains(w.Body.String(), "bad_cursor") {
				t.Errorf("%s: %d %s", q, w.Code, w.Body)
			}
		}

		// An item cursor of one Request does not open another.
		for i := range 2 {
			r.item(r.hidden, i, "planned", authority.TargetRef{Class: "user", RDN: "CN=hidden"})
			r.item(r.mine, i, "planned", authority.TargetRef{Class: "user", RDN: "CN=visible"})
		}
		var items page
		r.decode(r.get(dave, "/requests/"+r.hidden+"/items?limit=1"), &items)
		if items.NextCursor == nil {
			t.Fatalf("items page: %+v", items)
		}
		icur := url.QueryEscape(*items.NextCursor)
		if w := r.get(alice, "/requests/"+r.hidden+"/items?cursor="+icur); w.Code != 404 {
			t.Errorf("non-party with a party's item cursor: %d %s", w.Code, w.Body)
		}
		w := r.get(alice, "/requests/"+r.mine+"/items?cursor="+icur)
		if w.Code != 200 || strings.Contains(w.Body.String(), "hidden") {
			t.Errorf("another Request's item cursor: %d %s", w.Code, w.Body)
		}
		if w := r.get(alice, "/requests?box=mine&cursor="+icur); !strings.Contains(w.Body.String(), "bad_cursor") {
			t.Errorf("item cursor on the list: %d %s", w.Code, w.Body)
		}
	})
}

// The detail and item rows show the recorded plan, and never the value of a secret change.
func TestDetailAndItemsReadThePlan(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		r := newRig(t, s)
		r.item(r.mine, 0, "planned", authority.TargetRef{Class: "user", RDN: "CN=Zoë, New"}, operation.StepPlan{Kind: "ad.object.create",
			Diff: []operation.Change{{Attribute: "userPrincipalName", After: []string{"zoe@example.com"}},
				{Attribute: "displayName", Secret: true, After: []string{"s3cret-value"}}}})
		r.item(r.mine, 1, "planned", authority.TargetRef{Class: "user", GUID: dave},
			operation.StepPlan{Kind: "ad.account.disable", KindOnly: true}, operation.StepPlan{Kind: "ad.object.delete", Reversibility: operation.Irreversible})
		r.item(r.mine, 2, "blocked", authority.TargetRef{Class: "user", GUID: erin})

		w := r.get(alice, "/requests/"+r.mine+"/items")
		var p page
		r.decode(w, &p)
		if len(p.Items) != 3 || strings.Contains(w.Body.String(), "s3cret") {
			t.Fatalf("items: %s", w.Body)
		}
		if a := p.Items[0]; a["effect"] != "create" || a["targetName"] != "Zoë, New" || a["userPrincipalName"] != "zoe@example.com" || a["targetObjectGuid"] != nil {
			t.Errorf("create row: %v", a)
		}
		if a := p.Items[1]; a["effect"] != "delete" || a["irreversible"] != true || a["targetObjectGuid"] != dave {
			t.Errorf("delete row: %v", a)
		}
		if a := p.Items[2]; a["effect"] != "noop" || a["blocked"] != true {
			t.Errorf("blocked row: %v", a)
		}
		var f page
		r.decode(r.get(alice, "/requests/"+r.mine+"/items?effect=delete"), &f)
		if len(f.Items) != 1 || f.NextCursor != nil {
			t.Errorf("effect filter: %+v", f)
		}

		var d struct {
			Request           map[string]any   `json:"request"`
			BlockedCount      int              `json:"blockedCount"`
			IrreversibleCount int              `json:"irreversibleCount"`
			PlanCounts        []map[string]any `json:"planCounts"`
		}
		dw := r.get(alice, "/requests/"+r.mine)
		if err := jsonv2.Unmarshal(dw.Body.Bytes(), &d); err != nil || dw.Code != 200 {
			t.Fatalf("detail: %d %v %s", dw.Code, err, dw.Body)
		}
		if d.BlockedCount != 1 || d.IrreversibleCount != 1 || len(d.PlanCounts) != 2 || d.Request["itemCount"] != float64(3) ||
			strings.Contains(dw.Body.String(), "s3cret") {
			t.Errorf("detail: %s", dw.Body)
		}
		for _, k := range []string{"canDecide", "canWithdraw", "canResubmit", "canRetryFailedItems"} {
			if d.Request[k] != false {
				t.Errorf("%s = %v with no approval engine", k, d.Request[k])
			}
		}
	})
}

// With the switch off every read of Requests is 404 feature_disabled, for parties and admins alike, while
// the settings still answer; and it is per tenant.
func TestSwitchedOffReadsAre404(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		r := newRig(t, s)
		r.setSwitch(r.a, false)
		for _, user := range []string{alice, eve, admin} {
			for _, path := range []string{"/requests?box=mine", "/requests?box=all", "/requests/counts", "/requests/" + r.mine,
				"/requests/" + r.mine + "/items", "/requests/" + r.hidden} {
				w := r.get(user, path)
				if w.Code != 404 || !strings.Contains(w.Body.String(), "feature_disabled") {
					t.Errorf("%s %s: %d %s", user, path, w.Code, w.Body)
				}
			}
		}
		var set map[string]any
		r.decode(r.get(admin, "/workflow/settings"), &set)
		if set["enabled"] != false {
			t.Errorf("settings: %v", set)
		}
		if w := send(r.srvB, alice, "GET", "/requests/"+r.foreign, ""); w.Code != 200 {
			t.Errorf("tenant b after a's switch-off: %d %s", w.Code, w.Body)
		}
	})
}

// Every unbuilt or unwired write answers 501 and changes nothing.
func TestWritesAnswer501(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		r := newRig(t, s)
		hash := fmt.Sprintf("%064x", 1)
		snapshot := func() (s string) {
			r.must(r.a, func(ctx context.Context, tx dbstore.Tx) error {
				return tx.QueryRow(ctx, `SELECT (SELECT string_agg(state || ':' || version, ',' ORDER BY number) FROM public.workflow_requests) || ' ' ||
  (SELECT count(*) FROM public.workflow_approval_decisions) || ' ' || (SELECT workflow_enabled FROM public.workflow_settings)`).Scan(&s)
			})
			return s
		}
		before := snapshot()
		base := "/requests/" + r.mine
		for _, c := range []struct{ user, method, path, body string }{
			{bob, "POST", base + "/approve", `{"planHash":"` + hash + `"}`},
			{bob, "POST", base + "/reject", `{"planHash":"` + hash + `","reason":"no thanks"}`},
			{alice, "POST", base + "/withdraw", `{}`},
			{alice, "POST", base + "/resubmit", ""},
			{alice, "POST", base + "/retry-failed-items", ""},
		} {
			w := send(r.srv, c.user, c.method, c.path, c.body, "Idempotency-Key", "key-0000001")
			if w.Code != 501 {
				t.Errorf("%s %s: %d %s", c.method, c.path, w.Code, w.Body)
			}
		}
		if after := snapshot(); after != before {
			t.Errorf("a write changed state: %s -> %s", before, after)
		}
	})
}

// A hand-made cursor is the client's mistake, never a server error.
func TestForgedCursorsAreNotServerErrors(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		r := newRig(t, s)
		forge := func(json string) string { return base64.RawURLEncoding.EncodeToString([]byte(json)) }
		for _, path := range []string{
			"/requests/" + r.mine + "/items?cursor=" + forge(`{"a":4294967296}`),
			"/requests?box=mine&cursor=" + forge(`{"f":"submitted","d":true,"k":"a\u0000","n":1}`),
			"/requests?box=mine&q=a%00",
		} {
			if w := r.get(alice, path); w.Code != 400 || !strings.Contains(w.Header().Get("Content-Type"), "application/problem+json") {
				t.Errorf("%s: %d %s", path, w.Code, w.Body)
			}
		}
	})
}
