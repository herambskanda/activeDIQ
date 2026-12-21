package alerts

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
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
	on := Settings{AlertsEnabled: true, NotifyAdmins: true, EmailEnabled: true}
	noAlerts, noAdmins, noEmail := on, on, on
	noAlerts.AlertsEnabled, noAdmins.NotifyAdmins, noEmail.EmailEnabled = false, false, false
	if !on.Reduces(noAlerts) || !on.Reduces(noAdmins) || !on.Reduces(noEmail) || on.Reduces(on) || (Settings{}).Reduces(on) {
		t.Fatal("Reduces")
	}
}

func TestMailBodies(t *testing.T) {
	r := MailRenderer{Origin: "https://iq.example.test"}
	a := Alert{RequestID: "r1", Class: ItemFailed, Counts: Counts{Failed: 3, Total: 20}}
	if c := r.failed(a, false); c.Subject != subjectFailed || !strings.Contains(c.Text, "3 failed") {
		t.Errorf("tenant-wide: %+v", c)
	}
	if c := r.failed(a, true); strings.Contains(c.Text, "Items:") {
		t.Errorf("counts disclosed: %q", c.Text)
	}
	c := r.reduced(map[string]string{offEmail: "1"})
	if c.Subject != subjectReduced || !strings.Contains(c.Text, "e-mail was turned off") || strings.Contains(c.Text, "alerts were turned off") {
		t.Errorf("reduction: %+v", c)
	}
	if !(Settings{EmailEnabled: true}).Reduces(Settings{}) {
		t.Error("turning e-mail off is a reduction")
	}
}
