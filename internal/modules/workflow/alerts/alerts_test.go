package alerts

import (
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/operation"
)

// alert_not_raised_table and the four classes (AC-55 to AC-58).
func TestClassify(t *testing.T) {
	one, none := Counts{Failed: 1}, Counts{Blocked: 2}
	for _, c := range []struct {
		state    operation.OperationState
		approved bool
		items    Counts
		want     Class
	}{
		{operation.OpPartiallySucceeded, true, one, ItemFailed},
		{operation.OpPartiallySucceeded, true, none, ""},
		{operation.OpFailed, true, Counts{}, RunFailed},
		{operation.OpPlanFailed, true, Counts{}, NotExecuted},
		{operation.OpCancelled, true, one, RunCancelled},
		{operation.OpCancelled, true, Counts{}, ""},
		{operation.OpSucceeded, true, one, ""},
		{operation.OpFailed, false, one, ""},
	} {
		got, ok := Classify(Closed{Operation: c.state, Approved: c.approved, Items: c.items})
		if ok != (c.want != "") || (ok && got != c.want) {
			t.Errorf("Classify(%s, %v, %+v) = %q, %v; want %q", c.state, c.approved, c.items, got, ok, c.want)
		}
	}
}

func TestRecipients(t *testing.T) {
	to, dropped, unowned := Recipients(Parties{Requester: "r", Deciders: []string{"d", "r"}, Admins: []string{"b", "a", "d"}, Owners: []string{"o"}}, true)
	if !slices.Equal(to, []string{"r", "d", "a", "b"}) || dropped != 0 || unowned {
		t.Fatalf("with admins: %v %d %v", to, dropped, unowned)
	}
	to, _, _ = Recipients(Parties{Requester: "r", Admins: []string{"a"}}, false)
	if !slices.Equal(to, []string{"r"}) {
		t.Fatalf("admins off: %v", to)
	}
	to, _, unowned = Recipients(Parties{Admins: []string{"a"}, Owners: []string{"o"}}, false)
	if !slices.Equal(to, []string{"a", "o"}) || !unowned {
		t.Fatalf("unowned: %v %v", to, unowned)
	}
	admins := make([]string, 58)
	for i := range admins {
		admins[i] = fmt.Sprintf("a%02d", i)
	}
	to, dropped, _ = Recipients(Parties{Requester: "r", Deciders: []string{"d"}, Admins: admins}, true)
	if len(to) != 50 || dropped != 10 || to[0] != "r" || to[1] != "d" {
		t.Fatalf("cap: %d %d %v", len(to), dropped, to[:2])
	}
}

// fw4_alert_body_typed: every field of an alert is an enum, integer, id or time, so no free text fits.
func TestFW4AlertBodyTyped(t *testing.T) {
	var walk func(reflect.Type, string)
	walk = func(typ reflect.Type, path string) {
		switch {
		case typ == reflect.TypeFor[time.Time](), typ == reflect.TypeFor[Class](), typ.Kind() == reflect.Int:
		case typ.Kind() == reflect.Pointer:
			walk(typ.Elem(), path)
		case typ.Kind() == reflect.String && path == "Alert.RequestID":
		case typ.Kind() == reflect.Struct:
			for f := range typ.Fields() {
				walk(f.Type, path+"."+f.Name)
			}
		default:
			t.Errorf("%s has type %s: an alert carries only enums, integers, ids and times", path, typ)
		}
	}
	walk(reflect.TypeFor[Alert](), "Alert")
}

func TestDisclosedWithholdsCounts(t *testing.T) {
	a := Alert{Counts: Counts{Failed: 3, Total: 20}}
	if got, withheld := a.disclosed(false); !withheld || got.Counts != (Counts{}) {
		t.Fatalf("narrow scope: %+v %v", got.Counts, withheld)
	}
	if got, withheld := a.disclosed(true); withheld || got.Counts != a.Counts {
		t.Fatalf("tenant-wide: %+v %v", got.Counts, withheld)
	}
}

func TestReduces(t *testing.T) {
	on := Settings{true, true}
	if !on.Reduces(Settings{false, true}) || !on.Reduces(Settings{true, false}) || on.Reduces(on) || (Settings{}).Reduces(on) {
		t.Fatal("Reduces")
	}
}
