package contract

import (
	"net/url"
	"regexp"
	"strings"
)

// Exchange is one response, with only as much of its request as names it. Request bodies and request headers
// (the client secret, the bearer token) are never recorded.
type Exchange struct {
	Key     string            `json:"key"`
	Method  string            `json:"method"`
	Path    string            `json:"path"`
	Query   url.Values        `json:"query,omitempty"`
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    any               `json:"body,omitempty"` // decoded JSON; nil when the response was not JSON
}

// Recording is what a run saw. Only a redacted recording may be written anywhere.
type Recording struct {
	Label     string     `json:"label"`
	Exchanges []Exchange `json:"exchanges"`
}

const redacted = "redacted"

// safeFields may keep their value, and only when it also looks like an identifier, a timestamp or a word of a
// closed vocabulary. Everything else is replaced: redaction fails closed on a field it has never seen.
var safeFields = map[string]bool{
	"sys_id": true, "request": true, "cat_item": true, "opened_by": true, "requested_for": true, "request.requested_for": true,
	"request_item": true, "sc_item_option": true, "item_option_new": true, "item_option_new.type": true,
	"sys_updated_on": true, "active": true, "state": true, "approval": true, "token_type": true, "expires_in": true,
	"status": true, "error": true,
}

var safeValueRe = regexp.MustCompile(`^(|[0-9a-f]{32}|\d{4}-\d\d-\d\d \d\d:\d\d:\d\d|true|false|-?\d{1,3}|Bearer|failure|invalid_client|` +
	`not requested|requested|approved|rejected)$`)

// safeHeaders are the response headers a recording keeps, with the form their value must have.
var safeHeaders = map[string]*regexp.Regexp{
	"Content-Type":          regexp.MustCompile(`^(application|text)/[a-z0-9.+-]+$`),
	"X-Total-Count":         digitsRe,
	"Retry-After":           digitsRe,
	"X-RateLimit-Limit":     digitsRe,
	"X-RateLimit-Reset":     digitsRe,
	"X-RateLimit-Rule":      regexp.MustCompile(`^$`), // a rule name is the instance's own text
	"X-RateLimit-Remaining": digitsRe,
}

var digitsRe = regexp.MustCompile(`^\d{1,12}$`)

// Redact returns a copy with no token, secret, hostname, name or e-mail address: only sys_ids, timestamps and
// closed vocabulary survive. It keeps every field name and JSON type, so shapes are unchanged.
func Redact(r Recording) Recording {
	out := Recording{Label: r.Label}
	for _, x := range r.Exchanges {
		y := Exchange{Key: x.Key, Method: x.Method, Path: x.Path, Status: x.Status, Body: redactValue("", x.Body)}
		for name, values := range x.Query {
			if y.Query == nil {
				y.Query = url.Values{}
			}
			for _, v := range values {
				y.Query.Add(name, redactParam(name, v))
			}
		}
		for name, v := range x.Headers {
			re, ok := safeHeaders[name]
			if !ok {
				continue
			}
			if y.Headers == nil {
				y.Headers = map[string]string{}
			}
			if !re.MatchString(v) {
				v = redacted
			}
			y.Headers[name] = v
		}
		out.Exchanges = append(out.Exchanges, y)
	}
	return out
}

var (
	fieldListRe = regexp.MustCompile(`^[a-z0-9_.,]+$`)
	clauseRe    = regexp.MustCompile(`^([a-z0-9_.]+?)(>=|=|IN)(.*)$`)
	orderByRe   = regexp.MustCompile(`^ORDERBY[a-z0-9_.]+$`)
)

func redactParam(name, v string) string {
	switch name {
	case "sysparm_fields":
		if fieldListRe.MatchString(v) {
			return v
		}
	case "sysparm_limit", "sysparm_offset":
		if digitsRe.MatchString(v) {
			return v
		}
	case "sysparm_exclude_reference_link", "sysparm_display_value":
		if v == "true" || v == "false" || v == "all" {
			return v
		}
	case "sysparm_query":
		clauses := strings.Split(v, "^")
		for i, c := range clauses {
			m := clauseRe.FindStringSubmatch(c)
			switch {
			case orderByRe.MatchString(c):
			case m == nil:
				clauses[i] = redacted
			default:
				values := strings.Split(m[3], ",")
				for j := range values {
					values[j] = redactString(m[1], values[j])
				}
				clauses[i] = m[1] + m[2] + strings.Join(values, ",")
			}
		}
		return strings.Join(clauses, "^")
	}
	return redacted
}

func redactString(field, v string) string {
	if safeFields[field] && safeValueRe.MatchString(v) {
		return v
	}
	return redacted
}

// redactValue walks a decoded JSON value. field is the nearest field name; the "value" of a reference object
// belongs to the field that holds the object.
func redactValue(field string, v any) any {
	switch t := v.(type) {
	case map[string]any:
		m := make(map[string]any, len(t))
		for k, e := range t {
			name := k
			if k == "value" && field != "" {
				name = field
			}
			m[k] = redactValue(name, e)
		}
		return m
	case []any:
		s := make([]any, len(t))
		for i, e := range t {
			s[i] = redactValue(field, e)
		}
		return s
	case string:
		return redactString(field, t)
	case float64:
		if safeFields[field] {
			return t
		}
		return float64(0)
	default:
		return v
	}
}
