package snowtest_test

import (
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/modules/itsm/servicenow/snowtest"
)

const (
	clientID = "client-1"
	secret   = "s3cret-value"
	catA     = "11111111111111111111111111111111"
	userA    = "22222222222222222222222222222222"
	ritm1    = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	ritm2    = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	ritm3    = "cccccccccccccccccccccccccccccccc"
)

var t0 = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

type env struct {
	t     *testing.T
	f     *snowtest.Fake
	srv   *httptest.Server
	token string
}

func newEnv(t *testing.T) *env {
	t.Helper()
	f := snowtest.New(clientID, secret)
	f.SetClock(t0)
	srv := httptest.NewServer(f.Handler())
	t.Cleanup(srv.Close)
	e := &env{t: t, f: f, srv: srv}
	if err := f.PutCatalogItem(snowtest.CatalogItem{SysID: catA, Name: "Add me to a share", Active: true}); err != nil {
		t.Fatal(err)
	}
	if err := f.PutUser(snowtest.User{SysID: userA, UserName: "jdoe", Email: "jdoe@corp.example", EmployeeNumber: "E100"}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{ritm2, ritm1, ritm3} {
		if id == ritm3 {
			f.Advance(time.Minute)
		}
		if _, err := f.CreateTicket(snowtest.Ticket{SysID: id, CatItem: catA, OpenedBy: userA, RequestedFor: userA, Active: true,
			Variables: []snowtest.Variable{{Name: "group", Type: "choice", Value: "fin", Display: "Finance"}}}); err != nil {
			t.Fatal(err)
		}
	}
	status, body, _ := e.tokenRequest(url.Values{"grant_type": {"client_credentials"}, "client_id": {clientID}, "client_secret": {secret}})
	if status != 200 {
		t.Fatalf("token: %d %v", status, body)
	}
	e.token, _ = body["access_token"].(string)
	return e
}

func (e *env) do(req *http.Request) (int, map[string]any, http.Header) {
	e.t.Helper()
	res, err := e.srv.Client().Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		e.t.Fatal(err)
	}
	if got := res.Header.Get("Server"); got != snowtest.Label {
		e.t.Fatalf("Server header %q", got)
	}
	m := map[string]any{}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &m); err != nil {
			e.t.Fatalf("body %q: %v", raw, err)
		}
	}
	return res.StatusCode, m, res.Header
}

func (e *env) tokenRequest(form url.Values) (int, map[string]any, http.Header) {
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+"/oauth_token.do", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return e.do(req)
}

func (e *env) call(method, path string, q url.Values, body string) (int, map[string]any, http.Header) {
	u := e.srv.URL + path
	if q != nil {
		u += "?" + q.Encode()
	}
	req, _ := http.NewRequest(method, u, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+e.token)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	return e.do(req)
}

func (e *env) list(table string, q url.Values) (int, []map[string]any, http.Header) {
	status, body, h := e.call(http.MethodGet, "/api/now/table/"+table, q, "")
	var rows []map[string]any
	res, _ := body["result"].([]any)
	for _, r := range res {
		rows = append(rows, r.(map[string]any))
	}
	return status, rows, h
}

func ids(rows []map[string]any) string {
	var s []string
	for _, r := range rows {
		s = append(s, r["sys_id"].(string)[:1])
	}
	return strings.Join(s, "")
}

func TestListQueryOrderPagingAndTotal(t *testing.T) {
	e := newEnv(t)
	q := url.Values{"sysparm_query": {"active=true^cat_itemIN" + catA + "^sys_updated_on>=2026-01-02 03:04:05^ORDERBYsys_updated_on^ORDERBYsys_id"},
		"sysparm_fields": {"sys_id,sys_updated_on,request,request.requested_for"}, "sysparm_limit": {"2"}, "sysparm_exclude_reference_link": {"true"}}
	status, rows, h := e.list("sc_req_item", q)
	if status != 200 || ids(rows) != "ab" || h.Get("X-Total-Count") != "3" {
		t.Fatalf("%d %q total %q", status, ids(rows), h.Get("X-Total-Count"))
	}
	if rows[0]["sys_updated_on"] != "2026-01-02 03:04:05" || rows[0]["request.requested_for"] != userA || len(rows[0]) != 4 {
		t.Fatalf("row %v", rows[0])
	}
	q.Set("sysparm_offset", "2")
	if _, rows, _ = e.list("sc_req_item", q); ids(rows) != "c" {
		t.Fatalf("offset page %q", ids(rows))
	}
	q.Del("sysparm_exclude_reference_link")
	_, rows, _ = e.list("sc_req_item", q)
	if ref, ok := rows[0]["request"].(map[string]any); !ok || ref["value"] == "" || ref["link"] == "" {
		t.Fatalf("reference with link: %v", rows[0]["request"])
	}
}

func TestVariablesRead(t *testing.T) {
	e := newEnv(t)
	_, links, _ := e.list("sc_item_option_mtom", url.Values{"sysparm_query": {"request_itemIN" + ritm1}, "sysparm_fields": {"request_item,sc_item_option"}, "sysparm_exclude_reference_link": {"true"}})
	if len(links) != 1 || links[0]["request_item"] != ritm1 {
		t.Fatalf("links %v", links)
	}
	_, opts, _ := e.list("sc_item_option", url.Values{"sysparm_query": {"sys_idIN" + links[0]["sc_item_option"].(string)},
		"sysparm_fields": {"sys_id,value,item_option_new.name,item_option_new.type"}, "sysparm_display_value": {"all"}, "sysparm_exclude_reference_link": {"true"}})
	if len(opts) != 1 {
		t.Fatalf("options %v", opts)
	}
	v := opts[0]["value"].(map[string]any)
	if v["value"] != "fin" || v["display_value"] != "Finance" || opts[0]["item_option_new.name"].(map[string]any)["value"] != "group" {
		t.Fatalf("option %v", opts[0])
	}
}

func TestUnsupportedRequestsAreRefused(t *testing.T) {
	e := newEnv(t)
	cases := []struct {
		name, method, path string
		q                  url.Values
		body               string
	}{
		{"table", "GET", "/api/now/table/incident", nil, ""},
		{"path", "GET", "/api/now/attachment", nil, ""},
		{"single record read", "GET", "/api/now/table/sc_req_item/" + ritm1, nil, ""},
		{"method", "DELETE", "/api/now/table/sc_req_item/" + ritm1, nil, ""},
		{"parameter", "GET", "/api/now/table/sys_user", url.Values{"sysparm_view": {"x"}}, ""},
		{"operator", "GET", "/api/now/table/sys_user", url.Values{"sysparm_query": {"emailLIKEcorp"}}, ""},
		{"or", "GET", "/api/now/table/sys_user", url.Values{"sysparm_query": {"email=a^ORemail=b"}}, ""},
		{"unknown query field", "GET", "/api/now/table/sys_user", url.Values{"sysparm_query": {"password=a"}}, ""},
		{"unknown field", "GET", "/api/now/table/sys_user", url.Values{"sysparm_fields": {"user_password"}}, ""},
		{"patched field", "PATCH", "/api/now/table/sc_req_item/" + ritm1, nil, `{"assigned_to":"x"}`},
		{"patch other table", "PATCH", "/api/now/table/sys_user/" + userA, nil, `{"work_notes":"x"}`},
	}
	for _, c := range cases {
		status, body, _ := e.call(c.method, c.path, c.q, c.body)
		msg, _ := body["error"].(map[string]any)
		if status != 400 || msg == nil || msg["message"] != "unsupported_by_standin" {
			t.Errorf("%s: %d %v", c.name, status, body)
		}
	}
}

func TestTokenAndExpiry(t *testing.T) {
	e := newEnv(t)
	status, body, _ := e.tokenRequest(url.Values{"grant_type": {"client_credentials"}, "client_id": {clientID}, "client_secret": {"wrong"}})
	if status != 401 || body["error"] != "invalid_client" {
		t.Fatalf("wrong secret: %d %v", status, body)
	}
	status, body, _ = e.tokenRequest(url.Values{"grant_type": {"password"}})
	if status != 400 {
		t.Fatalf("password grant: %d %v", status, body)
	}
	e.f.SetTokenTTL(time.Second)
	_, body, _ = e.tokenRequest(url.Values{"grant_type": {"client_credentials"}, "client_id": {clientID}, "client_secret": {secret}})
	e.token = body["access_token"].(string)
	if status, _, _ := e.list("sys_user", nil); status != 200 {
		t.Fatalf("fresh token: %d", status)
	}
	e.f.Advance(2 * time.Second)
	if status, _, _ := e.list("sys_user", nil); status != 401 {
		t.Fatalf("expired token: %d", status)
	}
}

func TestRevokedClient(t *testing.T) {
	e := newEnv(t)
	e.f.RevokeClient()
	if status, _, _ := e.list("sys_user", nil); status != 401 {
		t.Fatalf("token of a revoked client: %d", status)
	}
	if status, _, _ := e.tokenRequest(url.Values{"grant_type": {"client_credentials"}, "client_id": {clientID}, "client_secret": {secret}}); status != 401 {
		t.Fatalf("revoked client got a token: %d", status)
	}
}

func TestPatchWritesJournalAndState(t *testing.T) {
	e := newEnv(t)
	e.f.Advance(20 * time.Minute)
	status, _, _ := e.call("PATCH", "/api/now/table/sc_req_item/"+ritm1, nil, `{"work_notes":"Received","state":"2"}`)
	if status != 200 {
		t.Fatalf("patch: %d", status)
	}
	j := e.f.Journal(ritm1)
	tk, _ := e.f.Ticket(ritm1)
	if len(j) != 1 || j[0].Text != "Received" || tk.State != "2" || !tk.UpdatedOn.Equal(t0.Add(21*time.Minute)) {
		t.Fatalf("journal %v ticket %+v", j, tk)
	}
	if status, _, _ := e.call("PATCH", "/api/now/table/sc_req_item/"+ritm1, nil, `{"work_notes":"no","state":"99"}`); status != 400 {
		t.Fatalf("unknown state: %d", status)
	}
	if len(e.f.Journal(ritm1)) != 1 {
		t.Fatal("a rejected PATCH must write nothing")
	}
	if status, _, _ := e.call("PATCH", "/api/now/table/sc_req_item/"+strings.Repeat("9", 32), nil, `{"work_notes":"x"}`); status != 404 {
		t.Fatalf("unknown record: %d", status)
	}
}

func TestFaults(t *testing.T) {
	e := newEnv(t)
	for kind, want := range map[snowtest.FaultKind]int{
		snowtest.FaultExpiredToken: 401, snowtest.FaultForbidden: 403, snowtest.FaultNotFound: 404, snowtest.FaultRateLimited: 429,
		snowtest.FaultServerError: 500, snowtest.FaultUnavailable: 503, snowtest.FaultAccepted: 202, snowtest.FaultACLSilence: 200,
	} {
		if err := e.f.InjectFault(snowtest.Fault{Table: "sys_user", Kind: kind, Count: 1, RetryAfterSeconds: 7}); err != nil {
			t.Fatal(err)
		}
		status, body, h := e.call("GET", "/api/now/table/sys_user", nil, "")
		if status != want {
			t.Errorf("%s: %d", kind, status)
		}
		if kind == snowtest.FaultRateLimited && (h.Get("Retry-After") != "7" || h.Get("X-RateLimit-Limit") == "" || h.Get("X-RateLimit-Reset") == "" || h.Get("X-RateLimit-Rule") == "") {
			t.Errorf("rate headers %v", h)
		}
		if res, _ := body["result"].([]any); kind == snowtest.FaultACLSilence && (res == nil || len(res) != 0) {
			t.Errorf("acl silence %v", body)
		}
		if status, rows, _ := e.list("sys_user", nil); status != 200 || len(rows) != 1 {
			t.Errorf("%s did not clear after its count: %d", kind, status)
		}
	}
	if err := e.f.InjectFault(snowtest.Fault{Kind: "nonsense"}); err == nil {
		t.Error("unknown fault kind accepted")
	}
}

func TestSlowFaultHonoursCancel(t *testing.T) {
	e := newEnv(t)
	if err := e.f.InjectFault(snowtest.Fault{Table: "sys_user", Kind: snowtest.FaultSlow, DelayMillis: 3600_000}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", e.srv.URL+"/api/now/table/sys_user", nil)
	req.Header.Set("Authorization", "Bearer "+e.token)
	if _, err := e.srv.Client().Do(req); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want deadline, got %v", err)
	}
}

func TestSeedValidation(t *testing.T) {
	f := snowtest.New(clientID, secret)
	if err := f.PutUser(snowtest.User{SysID: "x"}); err == nil {
		t.Error("bad sys_id accepted")
	}
	if _, err := f.CreateTicket(snowtest.Ticket{SysID: ritm1, CatItem: "nope"}); err == nil {
		t.Error("bad cat_item accepted")
	}
}
