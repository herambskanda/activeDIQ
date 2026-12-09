package contract_test

import (
	"context"
	"encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/modules/itsm/servicenow/contract"
	"github.com/skenzeriq/activediq/internal/modules/itsm/servicenow/snowtest"
)

const (
	clientID = "canary-client-id"
	secret   = "canary-client-secret"
)

// canaries are values that must never survive into a recording.
var canaries = []string{clientID, secret, "Canary Person", "canary.person@corp.example", "cperson", "EMP-90210",
	"Canary Catalog Item", "canary free text", "Canary Group", "RITM0000", "127.0.0.1", "canary-host.corp.example"}

const (
	catItem = "11111111111111111111111111111111"
	person  = "22222222222222222222222222222222"
	group   = "33333333333333333333333333333333"
)

func id(c string) string { return strings.Repeat(c, 32) }

// driver injects the stand-in faults a real instance cannot be told to produce.
type driver struct{ f *snowtest.Fake }

func (d driver) ExpireToken(context.Context) error {
	d.f.Advance(31 * time.Minute)
	return nil
}

func (d driver) DenyTable(_ context.Context, table string, silent bool) error {
	kind := snowtest.FaultForbidden
	if silent {
		kind = snowtest.FaultACLSilence
	}
	return d.f.InjectFault(snowtest.Fault{Table: table, Kind: kind, Count: 1})
}

func (d driver) Throttle(_ context.Context, table string) error {
	return d.f.InjectFault(snowtest.Fault{Table: table, Kind: snowtest.FaultRateLimited, Count: 1, RetryAfterSeconds: 30})
}

func seed(t *testing.T) (*snowtest.Fake, contract.Fixture) {
	t.Helper()
	f := snowtest.New(clientID, secret)
	start := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	f.SetClock(start)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(f.PutUser(snowtest.User{SysID: person, UserName: "cperson", Email: "canary.person@corp.example", EmployeeNumber: "EMP-90210"}))
	must(f.PutCatalogItem(snowtest.CatalogItem{SysID: catItem, Name: "Canary Catalog Item", Active: true}))
	fx := contract.Fixture{CatItem: catItem, User: person, Since: start.Format(snowtest.TimeLayout),
		Write: id("a"), Tie: [2]string{id("b"), id("c")}, MultiRow: id("d"), Inactive: id("e")}
	vars := []snowtest.Variable{
		{Name: "member", Type: snowtest.VarReference, Value: person, Display: "Canary Person"},
		{Name: "group", Type: snowtest.VarChoice, Value: "fin", Display: "Canary Group"},
		{Name: "urgent", Type: snowtest.VarBoolean, Value: "true"},
		{Name: "why", Type: snowtest.VarString, Value: "canary free text"},
	}
	for _, tk := range []snowtest.Ticket{
		{SysID: fx.Write, Active: true, Variables: vars},
		{SysID: fx.Tie[1], Active: true},
		{SysID: fx.Tie[0], Active: true},
		{SysID: fx.MultiRow, Active: true, Variables: []snowtest.Variable{{Name: "rows", Type: snowtest.VarMultiRow, Value: group}}},
		{SysID: fx.Inactive, Active: false},
	} {
		tk.CatItem, tk.OpenedBy, tk.RequestedFor = catItem, person, person
		_, err := f.CreateTicket(tk)
		must(err)
	}
	f.Advance(time.Minute)
	return f, fx
}

func run(t *testing.T, edit func(*contract.Target)) (contract.Report, contract.Recording) {
	t.Helper()
	f, fx := seed(t)
	srv := httptest.NewServer(f.Handler())
	t.Cleanup(srv.Close)
	target := contract.Target{Label: snowtest.Label, BaseURL: srv.URL, HTTP: srv.Client(), ClientID: clientID, ClientSecret: secret,
		Fixture: fx, Driver: driver{f}}
	if edit != nil {
		edit(&target)
	}
	return contract.Run(t.Context(), target)
}

func shapes(t *testing.T) []contract.Shape {
	t.Helper()
	s, err := contract.Shapes()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func Test_standin_matches_shapes(t *testing.T) {
	report, rec := run(t, nil)
	var ids []string
	for _, r := range report.Results {
		ids = append(ids, r.ID)
		if r.Status != contract.Passed {
			t.Errorf("%s %s: %s %s", r.ID, r.Name, r.Status, r.Detail)
		}
	}
	if got := strings.Join(ids, " "); got != "C1 C2 C3 C4 C5 C6 C7 C8 C9 C10" || !report.Passed() {
		t.Fatalf("checks run: %s passed=%v", got, report.Passed())
	}
	want := shapes(t)
	if diff := contract.Compare(want, contract.Observe(rec)); len(diff) != 0 {
		t.Fatalf("stand-in and shapes.json differ:\n%s", strings.Join(diff, "\n"))
	}
	for _, s := range want {
		// Nothing is recorded yet (S6): an entry may not claim to be.
		if s.Source != contract.Unverified {
			t.Errorf("%s: source %q, want %q until a run is recorded", s.ID, s.Source, contract.Unverified)
		}
	}
}

func clone(t *testing.T, in []contract.Shape) []contract.Shape {
	t.Helper()
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out []contract.Shape
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestCompareFailsOnAnyDifference(t *testing.T) {
	_, rec := run(t, nil)
	observed := contract.Observe(rec)
	want := shapes(t)
	i := slices.IndexFunc(want, func(s contract.Shape) bool { return s.ID == "c3.items" })
	if i < 0 {
		t.Fatal("no c3.items shape")
	}
	cases := map[string]func(want, got []contract.Shape) ([]contract.Shape, []contract.Shape){
		"field removed from shapes.json": func(w, g []contract.Shape) ([]contract.Shape, []contract.Shape) {
			delete(w[i].Body, "result[].number")
			return w, g
		},
		"field removed from the stand-in": func(w, g []contract.Shape) ([]contract.Shape, []contract.Shape) {
			for _, s := range g {
				delete(s.Body, "result[].number")
			}
			return w, g
		},
		"type changed": func(w, g []contract.Shape) ([]contract.Shape, []contract.Shape) {
			w[i].Body["result[].active"] = "boolean"
			return w, g
		},
		"header removed": func(w, g []contract.Shape) ([]contract.Shape, []contract.Shape) {
			delete(w[i].Headers, "X-Total-Count")
			return w, g
		},
		"status changed": func(w, g []contract.Shape) ([]contract.Shape, []contract.Shape) {
			w[i].Status = 201
			return w, g
		},
		"entry removed": func(w, g []contract.Shape) ([]contract.Shape, []contract.Shape) { return w[1:], g },
		"call not made": func(w, g []contract.Shape) ([]contract.Shape, []contract.Shape) { return w, g[1:] },
	}
	for name, edit := range cases {
		w, g := edit(clone(t, want), clone(t, observed))
		if len(contract.Compare(w, g)) == 0 {
			t.Errorf("%s: not detected", name)
		}
	}
}

// Test_standin_matches_recording is the recorded mode of AC-39: a recorded shape replaces the assumed one and the
// stand-in must equal it. testdata/recorded is written by the PDI run (S6); until then the mode is proved with a
// recording made here and doctored.
func Test_standin_matches_recording(t *testing.T) {
	_, rec := run(t, nil)
	observed := contract.Observe(rec)
	merged := contract.Merge(shapes(t), observed[:1])
	if len(merged) != len(shapes(t)) || merged[slices.IndexFunc(merged, func(s contract.Shape) bool { return s.ID == observed[0].ID })].Source != contract.Recorded {
		t.Fatalf("a recorded shape must replace the assumed one: %+v", merged)
	}
	if diff := contract.Compare(merged, observed); len(diff) != 0 {
		t.Fatalf("unchanged recording differs: %v", diff)
	}
	doctored := clone(t, observed[:1])
	doctored[0].Body["recorded_only_field"] = "string"
	diff := contract.Compare(contract.Merge(shapes(t), doctored), observed)
	if len(diff) != 1 || !strings.Contains(diff[0], contract.Recorded) {
		t.Fatalf("the stand-in differing from a recorded shape must be reported as such: %v", diff)
	}
	if _, err := os.Stat("testdata/recorded"); err == nil {
		t.Fatal("recorded files exist: load them here and compare (S6)")
	}
}

func Test_recording_redaction_clean(t *testing.T) {
	_, rec := run(t, nil)
	run := contract.Recording{Label: rec.Label, Exchanges: slices.Clone(rec.Exchanges)}
	// What a real instance could put in places the stand-in does not.
	rec.Exchanges = append(rec.Exchanges, contract.Exchange{Key: "x", Method: "GET", Path: "/api/now/table/sys_user",
		Query:   url.Values{"sysparm_query": {"email=canary.person@corp.example^user_nameINcperson,EMP-90210"}, "number": {"RITM0000001"}},
		Status:  500,
		Headers: map[string]string{"Content-Type": "text/html; host=canary-host.corp.example", "X-RateLimit-Rule": "canary-host.corp.example"},
		Body: map[string]any{"error": map[string]any{"message": "canary free text", "detail": "see https://canary-host.corp.example/x"},
			"result": []any{map[string]any{"state": "Canary Person", "company": "Canary Group", "sys_id": "canary.person@corp.example",
				"opened_by": map[string]any{"value": "cperson", "link": "https://canary-host.corp.example/u", "display_value": "Canary Person"}}}}})
	token := ""
	for _, x := range rec.Exchanges {
		if m, ok := x.Body.(map[string]any); ok && token == "" {
			token, _ = m["access_token"].(string)
		}
	}
	if token == "" {
		t.Fatal("no token in the raw recording")
	}
	marshal := func(r contract.Recording) string {
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	// The raw recording does hold what must go, so a clean result means something.
	raw := marshal(rec)
	for _, c := range []string{token, "canary.person@corp.example", "Canary Person", "canary free text", "canary-host.corp.example", "RITM0000"} {
		if !strings.Contains(raw, c) {
			t.Fatalf("raw recording lacks canary %q: this test would prove nothing", c)
		}
	}
	redacted := contract.Redact(rec)
	out := marshal(redacted)
	for _, c := range append(slices.Clone(canaries), token) {
		if strings.Contains(out, c) {
			t.Errorf("redacted recording holds %q", c)
		}
	}
	if redacted.Label != snowtest.Label {
		t.Errorf("label %q", redacted.Label)
	}
	if diff := contract.Compare(contract.Observe(run), contract.Observe(contract.Redact(run))); len(diff) != 0 {
		t.Errorf("redaction changed shapes: %v", diff)
	}
	if !strings.Contains(out, catItem) || !strings.Contains(out, "2026-01-02 03:04:05") {
		t.Errorf("redaction removed the sys_ids and timestamps a golden file needs")
	}
}

type undrivable struct{}

func (undrivable) ExpireToken(context.Context) error             { return contract.ErrNotDrivable }
func (undrivable) DenyTable(context.Context, string, bool) error { return contract.ErrNotDrivable }
func (undrivable) Throttle(context.Context, string) error        { return contract.ErrNotDrivable }

func TestReportNeverPassesAnUnprovenRequiredCheck(t *testing.T) {
	report, _ := run(t, func(tg *contract.Target) { tg.Driver = undrivable{} })
	got := map[string]contract.Status{}
	for _, r := range report.Results {
		got[r.ID] = r.Status
	}
	if got["C2"] != contract.NotProven || got["C8"] != contract.NotProven || got["C9"] != contract.NotProven || report.Passed() {
		t.Fatalf("%v passed=%v", got, report.Passed())
	}
	report, _ = run(t, func(tg *contract.Target) { tg.ClientSecret = "wrong" })
	if report.Passed() || report.Results[0].Status != contract.Failed {
		t.Fatalf("a wrong secret passed: %+v", report.Results[0])
	}
}

func TestRunDoesNotFollowRedirects(t *testing.T) {
	hits := 0
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits++ }))
	defer other.Close()
	redirecting := httptest.NewServer(http.RedirectHandler(other.URL, http.StatusTemporaryRedirect))
	defer redirecting.Close()
	report, _ := run(t, func(tg *contract.Target) { tg.BaseURL = redirecting.URL })
	if report.Passed() || hits != 0 {
		t.Fatalf("passed=%v hits=%d: the client secret must not follow a redirect", report.Passed(), hits)
	}
}
