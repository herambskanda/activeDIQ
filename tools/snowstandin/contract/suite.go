package contract

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"maps"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	timeLayout   = "2006-01-02 15:04:05" // unverified: C3 and C10 check it
	maxResponse  = 4 << 20
	itemFields   = "sys_id,number,cat_item,request,state,approval,active,opened_by,sys_updated_on"
	orderByStamp = "ORDERBYsys_updated_on^ORDERBYsys_id"
)

// ErrNotDrivable is a Driver's answer when the instance cannot be made to fail that way.
var ErrNotDrivable = errors.New("contract: this instance cannot be driven into that state")

// Driver puts the instance into the failure states the suite cannot reach by calling the contract.
type Driver interface {
	// ExpireToken makes every token issued so far expired.
	ExpireToken(ctx context.Context) error
	// DenyTable makes the next read of table denied by ACL, as a 403 or (silent) as an empty result.
	DenyTable(ctx context.Context, table string, silent bool) error
	// Throttle makes the next read of table rate limited.
	Throttle(ctx context.Context, table string) error
}

// Fixture names the records the instance holds before a run.
type Fixture struct {
	CatItem  string    // catalog item of every record below
	User     string    // sys_user who opened them and for whom they are
	Since    string    // a timestamp at or before the oldest record's sys_updated_on
	Write    string    // RITM with a reference, a choice, a boolean and a string variable; C7 writes to it
	Tie      [2]string // two RITMs with the same sys_updated_on, lower sys_id first; never written
	MultiRow string    // RITM with a multi-row variable set
	Inactive string    // RITM with active=false
}

// Target is the instance under test.
type Target struct {
	Label    string // what the instance is; written into the recording
	BaseURL  string
	HTTP     *http.Client
	ClientID string
	// ClientSecret is sent to BaseURL only: redirects are not followed.
	ClientSecret string
	Fixture      Fixture
	Driver       Driver
}

// Status is the outcome of one check.
type Status string

// A check that could not be exercised is NotProven, never Passed.
const (
	Passed    Status = "passed"
	Failed    Status = "failed"
	NotProven Status = "not_proven"
)

// Result is one check's outcome.
type Result struct {
	ID, Name string
	Required bool
	Status   Status
	Detail   string
}

// Report is the outcome of a run.
type Report struct{ Results []Result }

// Passed reports whether every required check passed.
func (r Report) Passed() bool {
	return len(r.Results) > 0 && !slices.ContainsFunc(r.Results, func(x Result) bool { return x.Required && x.Status != Passed })
}

type check struct {
	id, name string
	required bool
	run      func(*session) error
}

// checks is the table of spec e2-10 section 6b. C9 is best effort.
var checks = []check{
	{"C1", "token and client authentication style", true, (*session).c1},
	{"C2", "expired token", true, (*session).c2},
	{"C3", "request item list and requested_for", true, (*session).c3},
	{"C4", "catalog variables", true, (*session).c4},
	{"C5", "user read", true, (*session).c5},
	{"C6", "catalog item read", true, (*session).c6},
	{"C7", "work note and state write", true, (*session).c7},
	{"C8", "ACL denial", true, (*session).c8},
	{"C9", "rate limit headers", false, (*session).c9},
	{"C10", "timestamp granularity and ordering ties", true, (*session).c10},
}

// Run executes C1 to C10 in order. The recording is raw: pass it through Redact before it leaves memory.
func Run(ctx context.Context, t Target) (Report, Recording) {
	client := *t.HTTP
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	s := &session{ctx: ctx, t: t, http: &client, rec: Recording{Label: t.Label}}
	var report Report
	for _, c := range checks {
		s.detail = ""
		res := Result{ID: c.id, Name: c.name, Required: c.required, Status: Passed}
		err := c.run(s)
		res.Detail = s.detail
		if err != nil {
			res.Status, res.Detail = Failed, err.Error()
			if errors.Is(err, ErrNotDrivable) {
				res.Status = NotProven
			}
		}
		report.Results = append(report.Results, res)
	}
	return report, s.rec
}

type session struct {
	ctx    context.Context
	t      Target
	http   *http.Client
	rec    Recording
	token  string
	detail string
}

type response struct {
	status int
	header http.Header
	body   map[string]any
}

func (r response) rows() []map[string]any {
	list, _ := r.body["result"].([]any)
	out := make([]map[string]any, 0, len(list))
	for _, e := range list {
		m, _ := e.(map[string]any)
		out = append(out, m)
	}
	return out
}

func str(m map[string]any, k string) string {
	s, _ := m[k].(string)
	return s
}

// send performs one request and, when key is set, records the response under it.
func (s *session) send(key string, req *http.Request) (response, error) {
	res, err := s.http.Do(req)
	if err != nil {
		return response{}, err
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxResponse))
	if err != nil {
		return response{}, err
	}
	out := response{status: res.StatusCode, header: res.Header}
	var body any
	if json.Unmarshal(raw, &body) == nil {
		out.body, _ = body.(map[string]any)
	}
	if key != "" {
		x := Exchange{Key: key, Method: req.Method, Path: req.URL.Path, Query: req.URL.Query(), Status: res.StatusCode, Headers: map[string]string{}, Body: body}
		for name := range safeHeaders {
			v := res.Header.Get(name)
			if v == "" {
				continue
			}
			if name == "Content-Type" {
				v, _, _ = mime.ParseMediaType(v)
			}
			x.Headers[name] = v
		}
		s.rec.Exchanges = append(s.rec.Exchanges, x)
	}
	return out, nil
}

// grant asks for a token with the client in the form body, or in a Basic header.
func (s *session) grant(key, secret string, basic bool) (response, error) {
	form := url.Values{"grant_type": {"client_credentials"}}
	if !basic {
		form.Set("client_id", s.t.ClientID)
		form.Set("client_secret", secret)
	}
	req, err := http.NewRequestWithContext(s.ctx, http.MethodPost, s.t.BaseURL+"/oauth_token.do", strings.NewReader(form.Encode()))
	if err != nil {
		return response{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if basic {
		req.SetBasicAuth(url.QueryEscape(s.t.ClientID), url.QueryEscape(secret))
	}
	return s.send(key, req)
}

func (s *session) call(key, method, path string, q url.Values, body []byte) (response, error) {
	u := s.t.BaseURL + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(s.ctx, method, u, bytes.NewReader(body))
	if err != nil {
		return response{}, err
	}
	req.Header.Set("Authorization", "Bearer "+s.token)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return s.send(key, req)
}

// listQuery builds a read. query holds only fixture sys_ids, timestamps and constants.
func listQuery(query, fields string) url.Values {
	q := url.Values{"sysparm_fields": {fields}, "sysparm_limit": {"100"}, "sysparm_exclude_reference_link": {"true"}}
	if query != "" {
		q.Set("sysparm_query", query)
	}
	return q
}

// list reads a table and requires a 200 with a result array.
func (s *session) list(key, table string, q url.Values) (response, error) {
	res, err := s.call(key, http.MethodGet, "/api/now/table/"+table, q, nil)
	if err != nil {
		return res, err
	}
	if _, ok := res.body["result"].([]any); res.status != http.StatusOK || !ok {
		return res, fmt.Errorf("%s: status %d without a result array", table, res.status)
	}
	return res, nil
}

// byID returns the rows keyed by sys_id and requires one for every wanted id.
func byID(table string, rows []map[string]any, want ...string) (map[string]map[string]any, error) {
	m := map[string]map[string]any{}
	for _, r := range rows {
		m[str(r, "sys_id")] = r
	}
	for _, id := range want {
		if m[id] == nil {
			return nil, fmt.Errorf("%s: an expected record is missing", table)
		}
	}
	return m, nil
}

func (s *session) c1() error {
	var styles []string
	for _, basic := range []bool{false, true} {
		key, name := "c1.token", "params"
		if basic {
			key, name = "c1.token_basic", "header"
		}
		res, err := s.grant(key, s.t.ClientSecret, basic)
		if err != nil {
			return err
		}
		token := str(res.body, "access_token")
		if res.status != http.StatusOK || token == "" {
			continue
		}
		if ttl, _ := res.body["expires_in"].(float64); ttl <= 0 || !strings.EqualFold(str(res.body, "token_type"), "Bearer") {
			return errors.New("token response without a Bearer type and a positive expires_in")
		}
		s.token, styles = token, append(styles, name)
	}
	if len(styles) == 0 {
		return errors.New("no token with either client authentication style")
	}
	s.detail = "auth styles: " + strings.Join(styles, ", ")
	res, err := s.grant("c1.token_refused", "not-the-secret", false)
	if err != nil {
		return err
	}
	if res.status != http.StatusUnauthorized || str(res.body, "error") == "" {
		return fmt.Errorf("a wrong secret answered %d, want 401 with an OAuth error", res.status)
	}
	return nil
}

func (s *session) refresh() error {
	res, err := s.grant("", s.t.ClientSecret, false)
	if err != nil {
		return err
	}
	if s.token = str(res.body, "access_token"); s.token == "" {
		return fmt.Errorf("no new token: %d", res.status)
	}
	return nil
}

func (s *session) wantStatus(key, table string, status int) error {
	res, err := s.call(key, http.MethodGet, "/api/now/table/"+table, listQuery("", "sys_id"), nil)
	if err != nil {
		return err
	}
	if res.status != status {
		return fmt.Errorf("%s: status %d, want %d", table, res.status, status)
	}
	return nil
}

func (s *session) c2() error {
	good := s.token
	s.token = "not-a-token"
	err := s.wantStatus("c2.bad_token", "sys_user", http.StatusUnauthorized)
	s.token = good
	if err != nil {
		return err
	}
	if err := s.t.Driver.ExpireToken(s.ctx); err != nil {
		return err
	}
	if err := s.wantStatus("c2.expired", "sys_user", http.StatusUnauthorized); err != nil {
		return err
	}
	return s.refresh()
}

func (s *session) c3() error {
	f := s.t.Fixture
	res, err := s.list("c3.items", "sc_req_item", listQuery("active=true^cat_itemIN"+f.CatItem+"^sys_updated_on>="+f.Since+"^"+orderByStamp, itemFields))
	if err != nil {
		return err
	}
	items, err := byID("sc_req_item", res.rows(), f.Write, f.Tie[0], f.Tie[1], f.MultiRow)
	if err != nil {
		return err
	}
	if items[f.Inactive] != nil {
		return errors.New("active=true returned an inactive record")
	}
	if n, err := strconv.Atoi(res.header.Get("X-Total-Count")); err != nil || n != len(res.rows()) {
		return errors.New("X-Total-Count does not count the matching records")
	}
	requests := map[string]bool{}
	for _, r := range res.rows() {
		if _, err := time.Parse(timeLayout, str(r, "sys_updated_on")); err != nil {
			return errors.New("sys_updated_on is not in the expected layout")
		}
		if str(r, "request") == "" || str(r, "cat_item") != f.CatItem {
			return errors.New("reference fields are not plain sys_ids")
		}
		requests[str(r, "request")] = true
	}
	ids := slices.Sorted(maps.Keys(requests))
	res, err = s.list("c3.requests", "sc_request", listQuery("sys_idIN"+strings.Join(ids, ","), "sys_id,requested_for"))
	if err != nil {
		return err
	}
	parents, err := byID("sc_request", res.rows(), ids...)
	if err != nil {
		return err
	}
	for _, id := range ids {
		if str(parents[id], "requested_for") != f.User {
			return errors.New("sc_request.requested_for is not the expected user")
		}
	}
	// The alternative to the batched parent read: dot-walking from the item.
	res, err = s.list("c3.dotwalk", "sc_req_item", listQuery("sys_idIN"+f.Write, "sys_id,request.requested_for"))
	if err != nil {
		return err
	}
	if rows := res.rows(); len(rows) != 1 || str(rows[0], "request.requested_for") != f.User {
		s.detail = "dot-walking request.requested_for does not work; use the batched sc_request read"
	}
	return nil
}

func (s *session) c4() error {
	f := s.t.Fixture
	res, err := s.list("c4.links", "sc_item_option_mtom", listQuery("request_itemIN"+f.Write+","+f.MultiRow, "request_item,sc_item_option"))
	if err != nil {
		return err
	}
	var options []string
	for _, r := range res.rows() {
		options = append(options, str(r, "sc_item_option"))
	}
	if len(options) < 5 {
		return fmt.Errorf("%d variable links, want at least 5", len(options))
	}
	q := listQuery("sys_idIN"+strings.Join(options, ","), "sys_id,value,item_option_new,item_option_new.name,item_option_new.type")
	q.Set("sysparm_display_value", "all")
	res, err = s.list("c4.options", "sc_item_option", q)
	if err != nil {
		return err
	}
	part := func(r map[string]any, field, k string) string {
		m, _ := r[field].(map[string]any)
		return str(m, k)
	}
	types := map[string]int{}
	for _, r := range res.rows() {
		if part(r, "item_option_new.name", "value") == "" || part(r, "item_option_new.type", "value") == "" {
			return errors.New("a variable without a name or a type")
		}
		types[part(r, "item_option_new.type", "value")]++
	}
	if len(res.rows()) != len(options) || len(types) < 5 {
		return fmt.Errorf("%d options of %d types, want every link and five types", len(res.rows()), len(types))
	}
	return nil
}

func (s *session) c5() error {
	res, err := s.list("c5.users", "sys_user", listQuery("sys_idIN"+s.t.Fixture.User, "sys_id,user_name,email,employee_number"))
	if err != nil {
		return err
	}
	users, err := byID("sys_user", res.rows(), s.t.Fixture.User)
	if err != nil {
		return err
	}
	if u := users[s.t.Fixture.User]; str(u, "user_name") == "" || str(u, "email") == "" {
		return errors.New("the user has no user_name or email")
	}
	return nil
}

func (s *session) c6() error {
	res, err := s.list("c6.catalog", "sc_cat_item", listQuery("active=true^ORDERBYname", "sys_id,name,active"))
	if err != nil {
		return err
	}
	_, err = byID("sc_cat_item", res.rows(), s.t.Fixture.CatItem)
	return err
}

// patch writes a work note and a state to a request item.
func (s *session) patch(key, id, note, state string) (response, error) {
	body, err := json.Marshal(map[string]string{"work_notes": note, "state": state})
	if err != nil {
		return response{}, err
	}
	q := url.Values{"sysparm_fields": {"sys_id,state,sys_updated_on,sys_updated_by"}, "sysparm_exclude_reference_link": {"true"}}
	return s.call(key, http.MethodPatch, "/api/now/table/sc_req_item/"+url.PathEscape(id), q, body)
}

func (s *session) c7() error {
	f := s.t.Fixture
	res, err := s.patch("c7.patch", f.Write, "activeDIQ contract check", "2")
	if err != nil {
		return err
	}
	row, _ := res.body["result"].(map[string]any)
	if res.status != http.StatusOK || str(row, "state") != "2" {
		return fmt.Errorf("PATCH answered %d without the new state", res.status)
	}
	if str(row, "sys_updated_on") < f.Since || str(row, "sys_updated_by") == "" {
		return errors.New("PATCH did not stamp sys_updated_on and sys_updated_by")
	}
	res, err = s.patch("c7.bad_state", f.Write, "activeDIQ contract check", "999")
	if err != nil {
		return err
	}
	if res.status < 400 || res.status > 499 {
		return fmt.Errorf("an unknown state answered %d, want a refusal", res.status)
	}
	res, err = s.patch("c7.inactive", f.Inactive, "activeDIQ contract check", "3")
	if err != nil {
		return err
	}
	s.detail = fmt.Sprintf("PATCH on an inactive record answered %d", res.status)
	return nil
}

func (s *session) c8() error {
	if err := s.t.Driver.DenyTable(s.ctx, "sys_user", false); err != nil {
		return err
	}
	if err := s.wantStatus("c8.forbidden", "sys_user", http.StatusForbidden); err != nil {
		return err
	}
	if err := s.t.Driver.DenyTable(s.ctx, "sys_user", true); err != nil {
		return err
	}
	res, err := s.list("c8.silent", "sys_user", listQuery("", "sys_id"))
	if err != nil {
		return err
	}
	if len(res.rows()) != 0 {
		return errors.New("a silently denied read returned rows")
	}
	return nil
}

func (s *session) c9() error {
	if err := s.t.Driver.Throttle(s.ctx, "sys_user"); err != nil {
		return err
	}
	res, err := s.call("c9.limited", http.MethodGet, "/api/now/table/sys_user", listQuery("", "sys_id"), nil)
	if err != nil {
		return err
	}
	if _, err := strconv.Atoi(res.header.Get("Retry-After")); res.status != http.StatusTooManyRequests || err != nil {
		return fmt.Errorf("a throttled read answered %d without Retry-After in seconds", res.status)
	}
	return nil
}

func (s *session) c10() error {
	f := s.t.Fixture
	var stamps []string
	for offset, want := range f.Tie {
		q := listQuery("sys_idIN"+f.Tie[1]+","+f.Tie[0]+"^"+orderByStamp, "sys_id,sys_updated_on")
		q.Set("sysparm_limit", "1")
		q.Set("sysparm_offset", strconv.Itoa(offset))
		res, err := s.list("c10.page"+strconv.Itoa(offset), "sc_req_item", q)
		if err != nil {
			return err
		}
		rows := res.rows()
		if len(rows) != 1 || str(rows[0], "sys_id") != want {
			return errors.New("records sharing a timestamp do not page in sys_id order")
		}
		stamps = append(stamps, str(rows[0], "sys_updated_on"))
	}
	if _, err := time.Parse(timeLayout, stamps[0]); err != nil || stamps[0] != stamps[1] {
		return errors.New("the tied records do not share a second-granularity timestamp")
	}
	return nil
}
