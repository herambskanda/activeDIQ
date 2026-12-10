package snowtest

import (
	"cmp"
	"crypto/subtle"
	"encoding/json/v2"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const maxBody = 64 << 10

func writeJSON(w http.ResponseWriter, status int, v any) {
	b, err := json.Marshal(v, json.Deterministic(true))
	if err != nil {
		status, b = http.StatusInternalServerError, []byte(`{"status":"failure"}`)
	}
	w.Header().Set("Content-Type", "application/json;charset=UTF-8")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

func tableError(w http.ResponseWriter, status int, message, detail string) {
	writeJSON(w, status, map[string]any{"error": map[string]any{"message": message, "detail": detail}, "status": "failure"})
}

// unsupported refuses anything outside the listed surface. detail is a fixed string, never request data.
func unsupported(w http.ResponseWriter, detail string) {
	tableError(w, http.StatusBadRequest, "unsupported_by_standin", detail)
}

func unauthenticated(w http.ResponseWriter) {
	tableError(w, http.StatusUnauthorized, "User Not Authenticated", "Required to provide Auth information")
}

func notFound(w http.ResponseWriter) {
	tableError(w, http.StatusNotFound, "No Record found", "Record doesn't exist or ACL restricts the record retrieval")
}

// Handler serves the contract surface: the token endpoint, six readable tables and the sc_req_item PATCH.
func (f *Fake) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", Label)
		if r.URL.Path == "/oauth_token.do" && r.Method == http.MethodPost {
			f.serveToken(w, r)
			return
		}
		rest, ok := strings.CutPrefix(r.URL.Path, "/api/now/table/")
		if !ok {
			unsupported(w, "unknown path")
			return
		}
		table, id, hasID := strings.Cut(rest, "/")
		if _, known := schema[table]; !known {
			unsupported(w, "unknown table")
			return
		}
		read := r.Method == http.MethodGet && !hasID
		patch := r.Method == http.MethodPatch && table == "sc_req_item" && sysIDRe.MatchString(id)
		if !read && !patch {
			unsupported(w, "unknown method for this table")
			return
		}
		done, silent := f.applyFault(w, r, table)
		if done {
			return
		}
		if !f.authenticated(r) {
			unauthenticated(w)
			return
		}
		if read {
			f.serveList(w, r, table, silent)
			return
		}
		f.servePatch(w, r, id)
	})
}

// serveToken is the client-credentials grant. It accepts the client in the form or in a Basic header: which
// one a real instance wants is contract check C1.
func (f *Fake) serveToken(w http.ResponseWriter, r *http.Request) {
	if done, _ := f.applyFault(w, r, TokenTable); done {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	if err := r.ParseForm(); err != nil || r.URL.RawQuery != "" {
		unsupported(w, "unreadable token request")
		return
	}
	if r.PostForm.Get("grant_type") != "client_credentials" {
		unsupported(w, "only the client_credentials grant")
		return
	}
	id, secret := r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	if u, p, ok := r.BasicAuth(); ok {
		var e1, e2 error
		id, e1 = url.QueryUnescape(u)
		secret, e2 = url.QueryUnescape(p)
		if e1 != nil || e2 != nil {
			id, secret = "", ""
		}
	}
	f.mu.Lock()
	ok := !f.revoked && subtle.ConstantTimeCompare([]byte(id), []byte(f.clientID))&subtle.ConstantTimeCompare([]byte(secret), []byte(f.secret)) == 1
	var token string
	ttl := f.tokenTTL
	if ok {
		token = newID() + newID()
		f.tokens[token] = f.now().Add(ttl)
	}
	f.mu.Unlock()
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid_client", "error_description": "access_denied"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"access_token": token, "token_type": "Bearer", "expires_in": int64(ttl / time.Second)})
}

func (f *Fake) authenticated(r *http.Request) bool {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	f.mu.Lock()
	defer f.mu.Unlock()
	exp, known := f.tokens[token]
	return ok && known && f.now().Before(exp)
}

// cell is one field of one record. ref names the referenced table of a reference field.
type cell struct{ value, display, ref string }

type record map[string]cell

// schema is every table and field the stand-in knows, with the referenced table of reference fields.
// A dotted name is a dot-walk: served only when asked for.
var schema = map[string]map[string]string{
	"sc_req_item": {"sys_id": "", "number": "", "cat_item": "sc_cat_item", "request": "sc_request", "state": "", "approval": "",
		"active": "", "opened_by": "sys_user", "sys_updated_on": "", "sys_updated_by": "", "request.requested_for": "sys_user"},
	"sc_request":          {"sys_id": "", "requested_for": "sys_user"},
	"sc_item_option_mtom": {"sys_id": "", "request_item": "sc_req_item", "sc_item_option": "sc_item_option"},
	"sc_item_option":      {"sys_id": "", "value": "", "item_option_new": "item_option_new", "item_option_new.name": "", "item_option_new.type": ""},
	"sys_user":            {"sys_id": "", "user_name": "", "email": "", "employee_number": ""},
	"sc_cat_item":         {"sys_id": "", "name": "", "active": ""},
}

func (f *Fake) records(table string) []record {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []record
	add := func(values map[string]string, display map[string]string) {
		r := record{}
		for name, ref := range schema[table] {
			d, ok := display[name]
			if !ok {
				d = values[name]
			}
			r[name] = cell{value: values[name], display: d, ref: ref}
		}
		out = append(out, r)
	}
	switch table {
	case "sys_user":
		for _, u := range f.users {
			add(map[string]string{"sys_id": u.SysID, "user_name": u.UserName, "email": u.Email, "employee_number": u.EmployeeNumber}, nil)
		}
	case "sc_cat_item":
		for _, c := range f.catalog {
			add(map[string]string{"sys_id": c.SysID, "name": c.Name, "active": strconv.FormatBool(c.Active)}, nil)
		}
	case "sc_request":
		seen := map[string]bool{}
		for _, id := range sortedKeys(f.tickets) {
			if t := f.tickets[id]; !seen[t.Request] {
				seen[t.Request] = true
				add(map[string]string{"sys_id": t.Request, "requested_for": t.RequestedFor}, nil)
			}
		}
	default:
		for _, t := range f.tickets {
			switch table {
			case "sc_req_item":
				add(f.itemValues(t), nil)
			case "sc_item_option_mtom":
				for _, v := range t.Variables {
					add(map[string]string{"sys_id": derivedID("mtom", t.SysID, v.Name), "request_item": t.SysID,
						"sc_item_option": derivedID("option", t.SysID, v.Name)}, nil)
				}
			case "sc_item_option":
				for _, v := range t.Variables {
					add(map[string]string{"sys_id": derivedID("option", t.SysID, v.Name), "value": v.Value,
						"item_option_new":      derivedID("variable", t.CatItem, v.Name),
						"item_option_new.name": v.Name, "item_option_new.type": varTypeCodes[v.Type]},
						map[string]string{"value": cmp.Or(v.Display, v.Value), "item_option_new": v.Name})
				}
			}
		}
	}
	return out
}

func (f *Fake) itemValues(t *Ticket) map[string]string {
	return map[string]string{"sys_id": t.SysID, "number": t.Number, "cat_item": t.CatItem, "request": t.Request, "state": t.State,
		"approval": t.Approval, "active": strconv.FormatBool(t.Active), "opened_by": t.OpenedBy,
		"sys_updated_on": t.UpdatedOn.UTC().Format(TimeLayout), "sys_updated_by": t.UpdatedBy, "request.requested_for": t.RequestedFor}
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

var clauseRe = regexp.MustCompile(`^([a-z0-9_.]+?)(>=|=|IN)(.*)$`)

type query struct {
	where []func(record) bool
	order []string
}

// parseQuery reads the encoded-query subset =, >=, IN, ^ and ORDERBY.
func parseQuery(table, s string) (query, bool) {
	var q query
	if s == "" {
		return q, true
	}
	fields := schema[table]
	for _, c := range strings.Split(s, "^") {
		if name, ok := strings.CutPrefix(c, "ORDERBY"); ok {
			if _, known := fields[name]; !known {
				return q, false
			}
			q.order = append(q.order, name)
			continue
		}
		m := clauseRe.FindStringSubmatch(c)
		if m == nil {
			return q, false
		}
		name, op, value := m[1], m[2], m[3]
		if _, known := fields[name]; !known {
			return q, false
		}
		switch op {
		case "=":
			q.where = append(q.where, func(r record) bool { return r[name].value == value })
		case "IN":
			set := strings.Split(value, ",")
			q.where = append(q.where, func(r record) bool { return slices.Contains(set, r[name].value) })
		case ">=":
			// Only the timestamp is ordered; its layout compares as text.
			if _, err := time.Parse(TimeLayout, value); err != nil || name != "sys_updated_on" {
				return q, false
			}
			q.where = append(q.where, func(r record) bool { return r[name].value >= value })
		}
	}
	return q, true
}

var listParams = []string{"sysparm_query", "sysparm_fields", "sysparm_limit", "sysparm_offset", "sysparm_exclude_reference_link"}

// view is how records are rendered.
type view struct {
	fields      []string
	excludeLink bool
	displayAll  bool
	base        string
}

func parseView(w http.ResponseWriter, r *http.Request, table string, p url.Values) (view, bool) {
	v := view{base: "http://" + r.Host}
	if r.TLS != nil {
		v.base = "https://" + r.Host
	}
	if s := p.Get("sysparm_fields"); s != "" {
		v.fields = strings.Split(s, ",")
		for _, name := range v.fields {
			if _, ok := schema[table][name]; !ok {
				unsupported(w, "unknown field")
				return v, false
			}
		}
	} else {
		for _, name := range sortedKeys(schema[table]) {
			if !strings.Contains(name, ".") {
				v.fields = append(v.fields, name)
			}
		}
	}
	switch p.Get("sysparm_exclude_reference_link") {
	case "true":
		v.excludeLink = true
	case "", "false":
	default:
		unsupported(w, "sysparm_exclude_reference_link is true or false")
		return v, false
	}
	switch p.Get("sysparm_display_value") {
	case "":
	case "all":
		v.displayAll = true
	default:
		unsupported(w, "sysparm_display_value is all")
		return v, false
	}
	return v, true
}

func (v view) render(rec record) map[string]any {
	out := make(map[string]any, len(v.fields))
	for _, name := range v.fields {
		c := rec[name]
		link := ""
		if c.ref != "" && c.value != "" && !v.excludeLink {
			link = v.base + "/api/now/table/" + c.ref + "/" + url.PathEscape(c.value)
		}
		if !v.displayAll && link == "" {
			out[name] = c.value
			continue
		}
		m := map[string]any{"value": c.value}
		if v.displayAll {
			m["display_value"] = c.display
		}
		if link != "" {
			m["link"] = link
		}
		out[name] = m
	}
	return out
}

// knownParams reports whether every query parameter is allowed and given once.
func knownParams(p url.Values, allowed []string) bool {
	for k, vals := range p {
		if !slices.Contains(allowed, k) || len(vals) != 1 {
			return false
		}
	}
	return true
}

func intParam(p url.Values, name string, def, min int) (int, bool) {
	s := p.Get(name)
	if s == "" {
		return def, true
	}
	n, err := strconv.Atoi(s)
	return n, err == nil && n >= min && n <= 10000
}

func (f *Fake) serveList(w http.ResponseWriter, r *http.Request, table string, silent bool) {
	allowed := listParams
	if table == "sc_item_option" {
		allowed = append(slices.Clone(listParams), "sysparm_display_value")
	}
	p, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || !knownParams(p, allowed) {
		unsupported(w, "unknown or repeated parameter")
		return
	}
	q, ok := parseQuery(table, p.Get("sysparm_query"))
	if !ok {
		unsupported(w, "unsupported sysparm_query")
		return
	}
	v, ok := parseView(w, r, table, p)
	if !ok {
		return
	}
	limit, ok1 := intParam(p, "sysparm_limit", 100, 1)
	offset, ok2 := intParam(p, "sysparm_offset", 0, 0)
	if !ok1 || !ok2 {
		unsupported(w, "sysparm_limit or sysparm_offset out of range")
		return
	}
	var rows []record
	if !silent {
		for _, rec := range f.records(table) {
			if !slices.ContainsFunc(q.where, func(match func(record) bool) bool { return !match(rec) }) {
				rows = append(rows, rec)
			}
		}
	}
	slices.SortFunc(rows, func(a, b record) int {
		for _, name := range q.order {
			if c := strings.Compare(a[name].value, b[name].value); c != 0 {
				return c
			}
		}
		return strings.Compare(a["sys_id"].value, b["sys_id"].value)
	})
	w.Header().Set("X-Total-Count", strconv.Itoa(len(rows)))
	result := []any{}
	for i := offset; i < len(rows) && len(result) < limit; i++ {
		result = append(result, v.render(rows[i]))
	}
	writeJSON(w, http.StatusOK, map[string]any{"result": result})
}

// servePatch writes work_notes and state, and nothing else.
func (f *Fake) servePatch(w http.ResponseWriter, r *http.Request, id string) {
	p, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || !knownParams(p, []string{"sysparm_fields", "sysparm_exclude_reference_link"}) {
		unsupported(w, "unknown or repeated parameter")
		return
	}
	v, ok := parseView(w, r, "sc_req_item", p)
	if !ok {
		return
	}
	var body struct {
		WorkNotes *string `json:"work_notes"`
		State     *string `json:"state"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	if err := json.UnmarshalRead(r.Body, &body, json.RejectUnknownMembers(true)); err != nil {
		unsupported(w, "only work_notes and state can be written")
		return
	}
	if body.State != nil && !slices.Contains(states, *body.State) {
		unsupported(w, "unknown state value")
		return
	}
	f.mu.Lock()
	t, ok := f.tickets[id]
	var rec record
	if ok {
		changed := false
		if body.State != nil {
			t.State, changed = *body.State, true
		}
		if body.WorkNotes != nil && *body.WorkNotes != "" {
			f.journal[id] = append(f.journal[id], JournalEntry{At: f.now(), By: IntegrationUser, Text: *body.WorkNotes})
			changed = true
		}
		if changed {
			t.UpdatedOn, t.UpdatedBy = f.now(), IntegrationUser
		}
		rec = record{}
		values := f.itemValues(t)
		for name, ref := range schema["sc_req_item"] {
			rec[name] = cell{value: values[name], display: values[name], ref: ref}
		}
	}
	f.mu.Unlock()
	if !ok {
		notFound(w)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"result": v.render(rec)})
}
