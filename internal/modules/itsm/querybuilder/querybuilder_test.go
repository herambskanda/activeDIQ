package querybuilder

import (
	"errors"
	"math"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

const (
	catA = "0123456789abcdef0123456789abcdef"
	catB = "ABCDEF0123456789ABCDEF0123456789"
)

var since = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

func mustSysID(t testing.TB, s string) Value {
	t.Helper()
	v, err := SysID(s)
	if err != nil {
		t.Fatalf("SysID(%q): %v", s, err)
	}
	return v
}

func encoded(q *Query) (string, error) {
	v := url.Values{}
	if err := q.Apply(v); err != nil {
		if len(v) != 0 {
			return "", errors.New("a refused query was still applied")
		}
		return "", err
	}
	return v.Get("sysparm_query"), nil
}

func TestQueryEncodes(t *testing.T) {
	at, err := Time(since.In(time.FixedZone("x", 3600)))
	if err != nil {
		t.Fatal(err)
	}
	q := New().ActiveOnly().
		In(FieldCatItem, mustSysID(t, catA), mustSysID(t, catB)).
		AtLeast(FieldUpdatedOn, at).
		In(FieldState, Int(1), Int(2)).
		Eq(FieldRequest, mustSysID(t, catA)).
		OrderBy(FieldUpdatedOn).OrderBy(FieldSysID)
	got, err := encoded(q)
	if err != nil {
		t.Fatal(err)
	}
	want := "active=true^cat_itemIN" + catA + "," + catB + "^sys_updated_on>=2026-01-02 03:04:05^stateIN1,2^request=" + catA +
		"^ORDERBYsys_updated_on^ORDERBYsys_id"
	if got != want {
		t.Fatalf("query =\n%s\nwant\n%s", got, want)
	}
}

// Test_itsm_hostile_variables is the builder half of AC-15: no hostile text becomes a query value.
func Test_itsm_hostile_variables(t *testing.T) {
	corpus := []string{
		"", "*)(uid=*", `")(objectClass=*`, `CN=a\,b,DC=corp`, "a\x00b", "a‮b", strings.Repeat("a", 1<<20),
		"x' OR '1'='1", "^", "^ORDERBYname", catA + "^ORactive=false", catA + "^NQsys_idISNOTEMPTY", catA + "," + catB,
		catA + "\n", " " + catA, catA[:31], catA + "0", strings.Repeat("g", 32), "javascript:gs.now()",
		"0123456789abcdef0123456789abcde^", "０123456789abcdef0123456789abcdef"[:32],
	}
	for _, s := range corpus {
		v, err := SysID(s)
		if !errors.Is(err, ErrRefused) {
			t.Fatalf("SysID of a hostile value %.40q = %v, %v; want ErrRefused", s, v, err)
		}
		if s != "" && len(s) > 3 && strings.Contains(err.Error(), s) {
			t.Fatalf("the error echoes the value %.40q", s)
		}
		if _, err := encoded(New().Eq(FieldSysID, v)); !errors.Is(err, ErrRefused) {
			t.Fatalf("a refused value was encoded: %.40q", s)
		}
	}
}

func TestQueryRefuses(t *testing.T) {
	id := mustSysID(t, catA)
	at, _ := Time(since)
	for name, q := range map[string]*Query{
		"empty":                    New(),
		"order only":               New().OrderBy(FieldSysID),
		"zero field":               New().Eq(Field{}, id),
		"zero value":               New().Eq(FieldSysID, Value{}),
		"zero order field":         New().ActiveOnly().OrderBy(Field{}),
		"empty IN":                 New().In(FieldCatItem),
		"too many IN":              New().In(FieldState, make([]Value, MaxIn+1)...),
		"int for a sys_id field":   New().Eq(FieldCatItem, Int(1)),
		"time for a sys_id field":  New().Eq(FieldSysID, at),
		"sys_id for a time field":  New().AtLeast(FieldUpdatedOn, id),
		"range on a sys_id field":  New().AtLeast(FieldSysID, id),
		"IN on a time field":       New().In(FieldUpdatedOn, at),
		"filter on an order field": New().Eq(FieldName, id),
		"error is sticky":          New().Eq(FieldSysID, Value{}).ActiveOnly(),
	} {
		if got, err := encoded(q); !errors.Is(err, ErrRefused) {
			t.Errorf("%s = %q, %v; want ErrRefused", name, got, err)
		}
	}
	for _, bad := range []time.Time{{}, time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(-1, 1, 1, 0, 0, 0, 0, time.UTC)} {
		if _, err := Time(bad); !errors.Is(err, ErrRefused) {
			t.Errorf("Time(%v) = %v; want ErrRefused", bad, err)
		}
	}
}

// Fuzz_itsm_encoded_query: whatever text and numbers arrive, an applied query is only closed field names,
// closed operators and values of the three shapes.
func Fuzz_itsm_encoded_query(f *testing.F) {
	for _, s := range []string{catA, catB, "^", "a^b", "x\x00", catA + "^ORDERBYname"} {
		f.Add(s, int64(0), int64(0))
	}
	f.Add(catA, int64(math.MinInt64), int64(math.MaxInt64))
	part := regexp.MustCompile(`^(active=true|(cat_item|sys_id)(=|IN)[0-9a-fA-F]{32}|state=-?[0-9]+|sys_updated_on>=[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}|ORDERBYsys_id)$`)
	f.Fuzz(func(t *testing.T, s string, n, unix int64) {
		v, verr := SysID(s)
		at, terr := Time(time.Unix(unix, 0))
		q := New().ActiveOnly().Eq(FieldCatItem, v).In(FieldSysID, v).Eq(FieldState, Int(n))
		if terr == nil {
			q.AtLeast(FieldUpdatedOn, at)
		}
		got, err := encoded(q.OrderBy(FieldSysID))
		if (verr != nil) != (err != nil) {
			t.Fatalf("value error %v, query error %v", verr, err)
		}
		if err != nil {
			return
		}
		for _, p := range strings.Split(got, "^") {
			if !part.MatchString(p) {
				t.Fatalf("part %q of %q is outside the closed shapes", p, got)
			}
		}
	})
}
