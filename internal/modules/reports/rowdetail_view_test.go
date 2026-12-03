package reports

import (
	"strings"
	"testing"
	"time"

	jsonv2 "encoding/json/v2"

	"github.com/skenzeriq/activediq/internal/modules/reports/api"
	"github.com/skenzeriq/activediq/internal/modules/reports/run"
	"github.com/skenzeriq/activediq/internal/platform/apihost/apitypes"
)

func viewOf(t *testing.T, f run.FrozenDetail, side string, names ...run.MemberName) (api.ReportRowDetail, string) {
	t.Helper()
	id, _ := apitypes.ParseUUID("0b0a1d2e-0000-4000-8000-0000000000d1")
	row, _ := apitypes.ParseUUID("0b0a1d2e-0000-4000-8000-0000000000d2")
	f.V = 1
	if f.ObjectGUID == "" {
		f.ObjectGUID = "0b0a1d2e-0000-4000-8000-0000000000d3"
	}
	f.ObservedAt = time.Date(2026, 11, 14, 9, 45, 0, 0, time.UTC)
	v, err := detailView(run.ID(id), row, side, run.RowDetail{Detail: f, Names: names})
	if err != nil {
		t.Fatal(err)
	}
	b, err := jsonv2.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var back api.ReportRowDetail
	if err := jsonv2.Unmarshal(b, &back); err != nil {
		t.Fatalf("the body does not decode as the contract: %v\n%s", err, b)
	}
	var errs apitypes.Errors
	back.Validate("", &errs)
	if errs.Len() != 0 {
		t.Fatalf("the body does not validate: %+v\n%s", errs, b)
	}
	return v, string(b)
}

// T-2551 acceptance 1: exactly one of the five kinds; what the history lacks is a typed unknown; the actor is
// notRecorded for a native change; no value of any kind.
func TestDetailViewKindsUnknownsAndActor(t *testing.T) {
	base := run.FrozenDetail{Name: "Ana Kowalska", Logon: "ana.kowalska", DN: "CN=Ana Kowalska,OU=Warsaw,OU=Staff,DC=corp,DC=example", Attributes: []string{"title", "department"}}
	for name, c := range map[string]struct {
		change, kind string
		mut          func(*run.FrozenDetail)
		has, not     []string
	}{
		"edited":      {"edited", "edited", nil, []string{`"attributes"`, `"valuesRecorded":false`, `"originAt":{"kind":"unknown"}`, `"version":{"kind":"unknown"}`, `"gapMinutes":{"kind":"unknown"}`, `"actor":{"kind":"notRecorded"}`, `"ouPath":{"kind":"text","value":"corp.example/Staff/Warsaw"}`, `"domain":"corp.example"`}, []string{`"names"`, `"restorableUntil"`}},
		"created":     {"created", "edited", nil, []string{`"kind":"edited"`}, nil},
		"unclassed":   {"unknown", "edited", nil, []string{`"kind":"edited"`}, nil},
		"credential":  {"credential", "credential", nil, []string{`"kind":"credential"`}, []string{`"attributes"`, `"names"`}},
		"permissions": {"permissions", "permissions", nil, []string{`"descriptorRead":false`}, []string{`"attributes"`}},
		"removed":     {"deleted", "removed", nil, []string{`"onOrBefore":true`, `"state":"removed_restore_unknown"`, `"restorableUntil":{"kind":"unknown"}`, `"restoreUnknownReason":"deleted_objects_not_readable"`, `"basis":"last_seen"`}, []string{`"attributes"`}},
		"activediq": {"edited", "edited", func(f *run.FrozenDetail) {
			f.Operation, f.Principal = "0b0a1d2e-0000-4000-8000-0000000000e1", "ana.admin"
		}, []string{`"actor":{"kind":"activediq"`, `"principal":"ana.admin"`, `"operation":"0b0a1d2e-0000-4000-8000-0000000000e1"`}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			f := base
			f.Change = c.change
			if c.mut != nil {
				c.mut(&f)
			}
			v, doc := viewOf(t, f, "add")
			if v.Kind != c.kind {
				t.Fatalf("kind %s, want %s: %s", v.Kind, c.kind, doc)
			}
			for _, w := range c.has {
				if !strings.Contains(doc, w) {
					t.Errorf("missing %s in %s", w, doc)
				}
			}
			for _, n := range c.not {
				if strings.Contains(doc, n) {
					t.Errorf("must not carry %s: %s", n, doc)
				}
			}
			for _, banned := range []string{"oldValue", "newValue", "before", "after"} {
				if strings.Contains(doc, banned) {
					t.Errorf("a value field %q appears: %s", banned, doc)
				}
			}
		})
	}
}

// A membership change totals the whole change, names only the in-scope page, and says which side it is.
func TestDetailViewMembershipTotalsAndSide(t *testing.T) {
	f := run.FrozenDetail{Change: "edited", Name: "Sales", DN: "CN=Sales,OU=Groups,DC=corp,DC=example", Attributes: []string{"member"}, Added: 2, Removed: 1, AddedOut: 1, RemovedOut: 3}
	v, doc := viewOf(t, f, "remove", run.MemberName{GUID: "0b0a1d2e-0000-4000-8000-0000000000f1", Name: "Bea"})
	m := v.Membership
	if v.Kind != "membership" || m == nil || m.AddedCount != 3 || m.RemovedCount != 4 || m.AddedOutOfScope != 1 || m.RemovedOutOfScope != 3 ||
		m.Side != api.ReportMembershipSideValueRemoved || len(m.Names.Items) != 1 {
		t.Fatalf("membership = %+v", m)
	}
	if !strings.Contains(doc, `"logonName":{"kind":"absent"}`) {
		t.Fatalf("a group has no logon name: %s", doc)
	}
}

func TestDomainAndOUPath(t *testing.T) {
	for dn, want := range map[string][2]string{
		"CN=A,OU=Warsaw,OU=Staff,DC=corp,DC=example": {"corp.example", "corp.example/Staff/Warsaw"},
		"CN=A,CN=Users,DC=corp,DC=example":           {"corp.example", "corp.example/Users"},
		"CN=A,DC=corp":                               {"corp", "corp"},
		"not a dn":                                   {"", ""},
		"CN=A,OU=X":                                  {"", ""},
	} {
		if d, p := domainAndOUPath(dn); d != want[0] || p != want[1] {
			t.Errorf("%s: %q %q, want %q", dn, d, p, want)
		}
	}
}
