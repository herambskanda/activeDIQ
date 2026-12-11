// Package querybuilder is the one builder of a ServiceNow encoded query (the sysparm_query parameter;
// safe primitive of spec e2-10 section 9). The field names are a closed list, the operators are fixed, and a
// value is only a 32-hex sys_id, an integer or a UTC "YYYY-MM-DD HH:MM:SS" timestamp. The encoded-query
// syntax has no escaping, so nothing else is ever written into one. fitness-safeprim bans the parameter's
// name everywhere else (rule sysparm-query-literal).
package querybuilder

import (
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ErrRefused is wrapped by every refusal. The error never carries the refused value.
var ErrRefused = errors.New("querybuilder: refused")

// MaxIn is the most values one IN list takes (the largest page the poller reads).
const MaxIn = 500

const param = "sysparm_query"

type kind uint8

const (
	kindNone  kind = iota // the zero Value and the zero Field
	kindOrder             // a field that can only order
	kindSysID
	kindInt
	kindTime
)

// Field is one of the closed list below; the zero Field is refused.
type Field struct {
	name string
	kind kind
}

// The fields the adapter queries (spec e2-10 FR-15, FR-17).
var (
	FieldSysID       = Field{"sys_id", kindSysID}
	FieldCatItem     = Field{"cat_item", kindSysID}
	FieldRequest     = Field{"request", kindSysID}
	FieldRequestItem = Field{"request_item", kindSysID}
	FieldUpdatedOn   = Field{"sys_updated_on", kindTime}
	FieldState       = Field{"state", kindInt}
	FieldName        = Field{"name", kindOrder}
)

// Value is a checked query value. The zero Value is refused.
type Value struct {
	text string
	kind kind
}

// SysID accepts exactly 32 hex digits.
func SysID(s string) (Value, error) {
	if len(s) != 32 {
		return Value{}, refuse("a sys_id is 32 hex digits")
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return Value{}, refuse("a sys_id is 32 hex digits")
		}
	}
	return Value{s, kindSysID}, nil
}

// Int is an integer value, such as a request item state.
func Int(n int64) Value { return Value{strconv.FormatInt(n, 10), kindInt} }

// Time is t in UTC to the second. The zero time and years outside 1..9999 are refused.
func Time(t time.Time) (Value, error) {
	u := t.UTC()
	if t.IsZero() || u.Year() < 1 || u.Year() > 9999 {
		return Value{}, refuse("a timestamp is outside what the query format holds")
	}
	return Value{u.Format(time.DateTime), kindTime}, nil
}

// Query collects conditions and the order. The first refusal sticks and Apply returns it.
type Query struct {
	where, order []string
	err          error
}

// New returns an empty query.
func New() *Query { return &Query{} }

func refuse(why string) error { return fmt.Errorf("%w: %s", ErrRefused, why) }

func (q *Query) fail(why string) *Query {
	if q.err == nil {
		q.err = refuse(why)
	}
	return q
}

// ActiveOnly adds active=true, the one boolean condition the adapter uses.
func (q *Query) ActiveOnly() *Query {
	q.where = append(q.where, "active=true")
	return q
}

// Eq adds field=value.
func (q *Query) Eq(f Field, v Value) *Query {
	if f.kind < kindSysID || v.kind != f.kind {
		return q.fail("the value does not fit the field")
	}
	q.where = append(q.where, f.name+"="+v.text)
	return q
}

// AtLeast adds field>=value, for the time and integer fields.
func (q *Query) AtLeast(f Field, v Value) *Query {
	if (f.kind != kindTime && f.kind != kindInt) || v.kind != f.kind {
		return q.fail("the value does not fit a range on the field")
	}
	q.where = append(q.where, f.name+">="+v.text)
	return q
}

// In adds field IN the values, for the sys_id and integer fields.
func (q *Query) In(f Field, vs ...Value) *Query {
	if (f.kind != kindSysID && f.kind != kindInt) || len(vs) == 0 || len(vs) > MaxIn {
		return q.fail("an IN list needs a sys_id or integer field and 1 to 500 values")
	}
	texts := make([]string, len(vs))
	for i, v := range vs {
		if v.kind != f.kind {
			return q.fail("the value does not fit the field")
		}
		texts[i] = v.text
	}
	q.where = append(q.where, f.name+"IN"+strings.Join(texts, ","))
	return q
}

// OrderBy orders ascending by the field, after any order already added.
func (q *Query) OrderBy(f Field) *Query {
	if f.kind == kindNone {
		return q.fail("unknown order field")
	}
	q.order = append(q.order, "ORDERBY"+f.name)
	return q
}

// Apply sets the encoded query on v. A refused query, or one with no condition (a read of a whole table),
// leaves v unchanged.
func (q *Query) Apply(v url.Values) error {
	switch {
	case q.err != nil:
		return q.err
	case len(q.where) == 0:
		return refuse("a query needs a condition")
	}
	v.Set(param, strings.Join(append(append([]string(nil), q.where...), q.order...), "^"))
	return nil
}
