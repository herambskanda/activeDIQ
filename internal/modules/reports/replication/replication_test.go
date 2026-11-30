package replication_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/skenzeriq/activediq/internal/directory/attr/guid"
	"github.com/skenzeriq/activediq/internal/directory/attr/sid"
	"github.com/skenzeriq/activediq/internal/directory/sd"
	"github.com/skenzeriq/activediq/internal/modules/reports"
	"github.com/skenzeriq/activediq/internal/modules/reports/replication"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

var now = time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)

func in(right replication.RightState, dcs ...replication.DC) replication.Input {
	return replication.Input{Right: right, Now: now, Thresholds: replication.Thresholds{Warning: time.Hour, Failing: 24 * time.Hour},
		TombstoneLifetime: 180 * 24 * time.Hour, DCs: dcs, ReadCap: 100}
}

func at(d time.Duration) *connectorv1.TimeValue {
	return &connectorv1.TimeValue{Kind: &connectorv1.TimeValue_At{At: timestamppb.New(now.Add(-d))}}
}

func u32(v uint32) *uint32 { return &v }

func result(kind connectorv1.OutcomeKind, ns ...*connectorv1.InboundNeighbor) *connectorv1.ReplicationDcResult {
	return &connectorv1.ReplicationDcResult{
		Observed: &connectorv1.Observation{DcTime: timestamppb.New(now)},
		Outcome: &connectorv1.ReplicationDcResult_State{State: &connectorv1.ReplicationState{
			Attributes: []*connectorv1.AttributeOutcome{{Attribute: connectorv1.ReplicationAttribute_REPLICATION_ATTRIBUTE_INBOUND_NEIGHBORS, Kind: kind}},
			Neighbors:  ns,
		}},
	}
}

func good(host string) *connectorv1.InboundNeighbor {
	return &connectorv1.InboundNeighbor{SourceDnsHost: host, PartitionDisplayDn: "DC=corp,DC=example", LastAttempt: at(time.Minute), LastSuccess: at(time.Minute), ConsecutiveFailures: u32(0)}
}

// TM-F-RIGHTS (c) / acceptance 1: the right absent makes every DC row Not reported and none Healthy, whatever came back.
func TestRightAbsentEveryRowNotReported(t *testing.T) {
	dcs := []replication.DC{
		{Host: "dc1.corp.example", Result: result(connectorv1.OutcomeKind_RETURNED, good("dc2.corp.example"))},
		{Host: "dc2.corp.example", Result: result(connectorv1.OutcomeKind_NOT_RETURNED)},
		{Host: "dc3.corp.example", Result: nil},
	}
	r := replication.Derive(in(replication.RightAbsent, dcs...))
	if len(r.Rows) != 3 {
		t.Fatalf("rows = %d, want one per DC", len(r.Rows))
	}
	for _, row := range r.Rows {
		if row.Status != replication.NotReported {
			t.Errorf("%s: status %s, want not_reported", row.DomainController, row.Status)
		}
	}
	if r.Counts[replication.Healthy] != 0 || r.Counts[replication.NotReported] != 3 {
		t.Errorf("counts = %v", r.Counts)
	}
	if r.Coverage.DCsAnswered != 0 || r.Coverage.DCsInScope != 3 || r.Coverage.Complete {
		t.Errorf("coverage = %+v, want 0 of 3", r.Coverage)
	}
	if r.Rows[0].Note != replication.ReasonRightNotGranted {
		t.Errorf("reason = %q", r.Rows[0].Note)
	}
}

// TM-F-RIGHTS (d): an empty result with the right unverified is Not reported, not "No inbound partners reported".
func TestEmptyWithRightUnverifiedIsNotReported(t *testing.T) {
	for _, kind := range []connectorv1.OutcomeKind{connectorv1.OutcomeKind_RETURNED, connectorv1.OutcomeKind_NOT_RETURNED, connectorv1.OutcomeKind_PERMISSION_DENIED} {
		r := replication.Derive(in(replication.RightUnverified, replication.DC{Host: "dc1", Result: result(kind)}))
		if r.Rows[0].Status != replication.NotReported || r.Rows[0].Note == replication.NoteNoInboundPartners {
			t.Errorf("kind %v: row %+v", kind, r.Rows[0])
		}
		if r.Coverage.DCsAnswered != 0 {
			t.Errorf("kind %v: counted as read", kind)
		}
	}
}

// The architect's reading (T-1722): right granted, empty list = answered, counts toward "Read from N of M";
// a Not reported empty row does not.
func TestEmptyWithRightGrantedCountsAsRead(t *testing.T) {
	r := replication.Derive(in(replication.RightGranted,
		replication.DC{Host: "dc1", Result: result(connectorv1.OutcomeKind_RETURNED)},
		replication.DC{Host: "dc2", Result: result(connectorv1.OutcomeKind_NOT_RETURNED)}))
	if r.Rows[0].Note != replication.NoteNoInboundPartners || r.Rows[0].Status == replication.Healthy {
		t.Errorf("dc1 row = %+v", r.Rows[0])
	}
	if r.Coverage.DCsAnswered != 1 || r.Coverage.DCsInScope != 2 || r.Coverage.Complete || len(r.Coverage.Unanswered) != 1 {
		t.Errorf("coverage = %+v", r.Coverage)
	}
}

func TestStatusDerivation(t *testing.T) {
	cases := []struct {
		name string
		n    *connectorv1.InboundNeighbor
		want replication.Status
	}{
		{"healthy", good("p"), replication.Healthy},
		{"warning", &connectorv1.InboundNeighbor{LastSuccess: at(2 * time.Hour), ConsecutiveFailures: u32(0)}, replication.Warning},
		{"failing by age", &connectorv1.InboundNeighbor{LastSuccess: at(48 * time.Hour), ConsecutiveFailures: u32(0)}, replication.Failing},
		{"failing by failures", &connectorv1.InboundNeighbor{LastSuccess: at(time.Minute), ConsecutiveFailures: u32(3)}, replication.Failing},
		{"never succeeded", &connectorv1.InboundNeighbor{LastSuccess: &connectorv1.TimeValue{Kind: &connectorv1.TimeValue_Sentinel{Sentinel: connectorv1.TimeSentinel_TIME_SENTINEL_ZERO}}}, replication.Failing},
		{"failures unknown", &connectorv1.InboundNeighbor{LastSuccess: at(time.Minute)}, replication.NotReported},
		{"last success unknown", &connectorv1.InboundNeighbor{ConsecutiveFailures: u32(0)}, replication.NotReported},
	}
	for _, c := range cases {
		r := replication.Derive(in(replication.RightGranted, replication.DC{Host: "dc1", Result: result(connectorv1.OutcomeKind_RETURNED, c.n)}))
		if got := r.Rows[0].Status; got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
	// Counts sum to the row count and carry all four keys.
	r := replication.Derive(in(replication.RightGranted, replication.DC{Host: "dc1", Result: result(connectorv1.OutcomeKind_RETURNED, good("a"), good("b"))}))
	sum := 0
	for _, s := range []replication.Status{replication.Failing, replication.Warning, replication.Healthy, replication.NotReported} {
		v, ok := r.Counts[s]
		if !ok {
			t.Errorf("counts lack %s", s)
		}
		sum += v
	}
	if sum != len(r.Rows) {
		t.Errorf("sum %d != rows %d", sum, len(r.Rows))
	}
}

func TestLingeringRiskIsAnIndicator(t *testing.T) {
	old := &connectorv1.InboundNeighbor{LastSuccess: at(200 * 24 * time.Hour), ConsecutiveFailures: u32(0)}
	r := replication.Derive(in(replication.RightGranted, replication.DC{Host: "dc1", Result: result(connectorv1.OutcomeKind_RETURNED, old, good("p"))}))
	if r.Rows[0].Risk != replication.RiskAtRisk || r.Rows[1].Risk != replication.RiskNoIndication {
		t.Errorf("risks = %s, %s", r.Rows[0].Risk, r.Rows[1].Risk)
	}
	i := in(replication.RightGranted, replication.DC{Host: "dc1", Result: result(connectorv1.OutcomeKind_RETURNED, good("p"))})
	i.TombstoneLifetime = 0
	if got := replication.Derive(i).Rows[0].Risk; got != replication.RiskNotReported {
		t.Errorf("unknown tombstone lifetime: %s", got)
	}
}

// Hostile DC text (T-1721 note): C0, C1 (U+0085) and bidi controls never reach a row unescaped.
func TestHostileTextEscaped(t *testing.T) {
	hostile := "dc9.corp.example\u0085‮⁦\x1b[31m\r\n"
	n := good(hostile)
	n.PartitionDisplayDn = "DC=a‭,DC=b"
	n.LastResultText = "fail\u0085" + hostile
	r := replication.Derive(in(replication.RightGranted, replication.DC{Host: hostile, Domain: hostile, Result: result(connectorv1.OutcomeKind_RETURNED, n)}))
	row := r.Rows[0]
	for _, s := range []string{row.DomainController, row.Domain, row.Partition, row.PartnerDC, row.Error} {
		for _, c := range s {
			if c < 0x20 || c == 0x7f || (c >= 0x80 && c <= 0x9f) || (c >= 0x202a && c <= 0x202e) || (c >= 0x2066 && c <= 0x2069) {
				t.Errorf("control %U survived in %q", c, s)
			}
		}
	}
	if !strings.Contains(row.PartnerDC, `\u0085`) || !strings.Contains(row.PartnerDC, "\\u202e") {
		t.Errorf("not escaped visibly: %q", row.PartnerDC)
	}
	// An unanswered DC's name is escaped in the coverage too.
	r = replication.Derive(in(replication.RightGranted, replication.DC{Host: hostile}))
	if strings.ContainsRune(r.Coverage.Unanswered[0].DomainController, 0x202e) {
		t.Errorf("coverage name unescaped")
	}
}

func TestCapIsCoverageNotRows(t *testing.T) {
	i := in(replication.RightGranted, replication.DC{Host: "dc1", Result: result(connectorv1.OutcomeKind_RETURNED, good("p"))})
	i.NotReadByCap = 2
	r := replication.Derive(i)
	if r.Coverage.DCsInScope != 3 || r.Coverage.NotReadByCap != 2 || r.Coverage.Complete || len(r.Rows) != 1 {
		t.Errorf("%+v rows %d", r.Coverage, len(r.Rows))
	}
}

// --- TM-F-RIGHTS (a): the wizard output ---

func mustGUID(t *testing.T, s string) guid.GUID {
	t.Helper()
	g, err := guid.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func mustSID(t *testing.T, s string) sid.SID {
	t.Helper()
	v, err := sid.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestWizardEmitsExactlyMonitorTopologyACEOnHeads(t *testing.T) {
	right := mustGUID(t, "f98340fb-7c5b-4cdb-a00b-2ebdd0c3b2d6")
	heads := []guid.GUID{mustGUID(t, "11111111-1111-1111-1111-111111111111"), mustGUID(t, "22222222-2222-2222-2222-222222222222")}
	trustee := mustSID(t, "S-1-5-21-1-2-3-1105")
	gs, err := replication.PlanGrants(trustee, right, heads)
	if err != nil {
		t.Fatal(err)
	}
	if len(gs) != len(heads) {
		t.Fatalf("grants = %d, want one per head", len(gs))
	}
	for i, g := range gs {
		a := g.ACE
		if g.Head != heads[i] || a.Deny || a.Trustee != trustee || a.Mask != sd.MaskControlAccess || a.Flags != 0 ||
			a.ObjectType == nil || *a.ObjectType != right || a.InheritedObjectType != nil {
			t.Errorf("grant %d is not exactly the Monitor-Topology ACE: %+v", i, a)
		}
	}
}

func TestWizardRefusesWiderRightsAndPrivilegedTrustees(t *testing.T) {
	heads := []guid.GUID{mustGUID(t, "11111111-1111-1111-1111-111111111111")}
	ok := mustSID(t, "S-1-5-21-1-2-3-1105")
	right := mustGUID(t, "f98340fb-7c5b-4cdb-a00b-2ebdd0c3b2d6")
	for _, wider := range []string{"1131f6aa-9c07-11d1-f79f-00c04fc2dcd2", "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2", "89e95b76-444d-4c62-991a-0facbeda640c", "1131f6ac-9c07-11d1-f79f-00c04fc2dcd2", "1131f6ab-9c07-11d1-f79f-00c04fc2dcd2"} {
		if _, err := replication.PlanGrants(ok, mustGUID(t, wider), heads); err == nil {
			t.Errorf("accepted %s", wider)
		}
	}
	for _, s := range []string{"S-1-5-32-544", "S-1-5-21-1-2-3-512", "S-1-5-21-1-2-3-519", "S-1-5-21-1-2-3-518", "S-1-1-0", "S-1-5-11", "S-1-5-18"} {
		if _, err := replication.PlanGrants(mustSID(t, s), right, heads); err == nil {
			t.Errorf("accepted trustee %s", s)
		}
	}
	if _, err := replication.PlanGrants(ok, guid.GUID{}, heads); err == nil {
		t.Error("accepted a nil rights GUID")
	}
	if _, err := replication.PlanGrants(ok, right, nil); err == nil {
		t.Error("accepted no heads")
	}
	if _, err := replication.PlanGrants(ok, right, append(heads, heads[0])); err == nil {
		t.Error("accepted a duplicate head")
	}
}

// --- RBAC: the permission is distinct from reports.run and in no built-in role ---

func TestReplicationReadPermissionIsDistinctAndInNoBuiltInRole(t *testing.T) {
	if reports.ReplicationReadPermission == reports.RunPermission || reports.ReplicationReadPermission == reports.ReplicationConfigurePermission {
		t.Fatal("reports.replication.read must be its own permission")
	}
	if reports.ReplicationReadPermission != "reports.replication.read" {
		t.Fatalf("name = %q", reports.ReplicationReadPermission)
	}
	for _, r := range rbac.BuiltInRoles() {
		for _, p := range r.Permissions {
			if p == reports.ReplicationReadPermission || p == reports.ReplicationConfigurePermission {
				t.Errorf("built-in role %q holds %q; it is granted by an explicit assignment at partition-head scope", r.Name, p)
			}
		}
	}
}

// --- The wizard emits a plan only: no product code writes the ACE or reads repsFrom/repsTo ---

func TestPackageNeverWritesOrUsesRepsFromTo(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	forbidden := regexp.MustCompile(`(?i)repsFrom|repsTo|PlanDACL|DACLWrite|ShowDeleted|Deleted Objects`)
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if m := forbidden.Find(b); m != nil {
			t.Errorf("%s mentions %q", f, m)
		}
	}
}
