package replication

import (
	"slices"
	"strings"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/fleet"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// RightState is what the onboarding DACL check (TM-D31 rule 2) says about the Monitor-Topology right. It is never
// inferred from a successful read: an attribute-less entry is what a DC returns with or without the right (T-1510).
type RightState uint8

const (
	// RightUnverified is the zero value: the DACL check has not said "granted".
	RightUnverified RightState = iota
	// RightGranted: the head's DACL holds the typed ACE.
	RightGranted
	// RightAbsent: the check ran and the right is not granted.
	RightAbsent
)

// Status is the derived status of one row (ReportReplicationStatusValue).
type Status string

const (
	Healthy     Status = "healthy"
	Warning     Status = "warning"
	Failing     Status = "failing"
	NotReported Status = "not_reported"
)

// Risk is the lingering-object indicator (ReportLingeringRiskValue). An indicator, never a detection.
type Risk string

const (
	RiskAtRisk       Risk = "at_risk"
	RiskNoIndication Risk = "no_indication"
	RiskNotReported  Risk = "not_reported"
)

// Fixed reasons. None carries DC-supplied text.
const (
	ReasonRightNotGranted = "connection account lacks the replication-monitoring right (optional, see Connection)"
	ReasonNotAnswered     = "the domain controller did not answer"
	ReasonNotReturned     = "the domain controller returned no replication data"
	ReasonUndecodable     = "the replication data could not be read safely"
	NoteNoInboundPartners = "No inbound partners reported"
)

// Thresholds turn a last-success age into a status (seconds in the API).
type Thresholds struct{ Warning, Failing time.Duration }

// DC is what one read of one domain controller produced. Result is nil for a DC that was not read.
type DC struct {
	Host   string
	Domain string
	Result *connectorv1.ReplicationDcResult
}

// Input is a SYS-03 run's input.
type Input struct {
	Right      RightState
	Now        time.Time
	Thresholds Thresholds
	// TombstoneLifetime is zero when it was not read; every risk cell is then not_reported.
	TombstoneLifetime time.Duration
	DCs               []DC
	// NotReadByCap is the count of DCs in scope the read cap left unread (they have no row).
	NotReadByCap int
	// ReadCap is the cap in force.
	ReadCap int
}

// Row is one report row. Every text field has been escaped; a nil pointer is "the DC did not return it".
type Row struct {
	DomainController string
	Domain           string
	Partition        string
	PartnerDC        string
	LastAttempt      *time.Time
	LastSuccess      *time.Time
	NeverSucceeded   bool
	Failures         *uint32
	ErrorCode        *uint32
	Error            string
	Status           Status
	Risk             Risk
	// Note is a fixed row label ("No inbound partners reported") or a Not-reported reason.
	Note   string
	ReadAt *time.Time
}

// Unanswered is a DC that was read (or tried) and gave no usable data.
type Unanswered struct{ DomainController, Reason string }

// Coverage is the report's "Read from N of M" line.
type Coverage struct {
	DCsInScope   int
	DCsAnswered  int
	Complete     bool
	Unanswered   []Unanswered
	NotReadByCap int
	ReadCap      int
}

// Report is the derived result.
type Report struct {
	Rows     []Row
	Coverage Coverage
	// Counts has one entry for each of failing, warning, healthy, not_reported, zeros included.
	Counts map[Status]int
}

// Escape makes DC-supplied text safe to render and export: C0/C1 controls, the bidi controls U+202A-U+202E and
// U+2066-U+2069 and the other invisible separators become \uXXXX escapes (TM-D24 rule C, TM-D31 rule 5).
func Escape(s string) string { return fleet.SanitizeStatusText(s) }

// Derive builds the report. The right being absent or unverified is decided first and wins over anything a DC
// returned for "empty" outcomes: the product never says healthy on the strength of an attribute-less entry.
func Derive(in Input) Report {
	r := Report{Counts: map[Status]int{Failing: 0, Warning: 0, Healthy: 0, NotReported: 0}}
	dcs := slices.Clone(in.DCs)
	slices.SortFunc(dcs, func(a, b DC) int { return strings.Compare(a.Host, b.Host) })
	r.Coverage = Coverage{DCsInScope: len(dcs) + in.NotReadByCap, NotReadByCap: in.NotReadByCap, ReadCap: in.ReadCap}

	for _, dc := range dcs {
		rows, reason, answered := dcRows(in, dc)
		if answered {
			r.Coverage.DCsAnswered++
		} else {
			r.Coverage.Unanswered = append(r.Coverage.Unanswered, Unanswered{DomainController: Escape(dc.Host), Reason: reason})
		}
		for _, row := range rows {
			r.Counts[row.Status]++
			r.Rows = append(r.Rows, row)
		}
	}
	r.Coverage.Complete = r.Coverage.DCsAnswered == r.Coverage.DCsInScope && in.NotReadByCap == 0
	return r
}

func notReportedRow(dc DC, reason string, readAt *time.Time) Row {
	return Row{DomainController: Escape(dc.Host), Domain: Escape(dc.Domain), Status: NotReported, Risk: RiskNotReported, Note: reason, ReadAt: readAt}
}

// dcRows returns the rows of one DC, the reason when it did not answer, and whether it counts as read.
func dcRows(in Input, dc DC) (rows []Row, reason string, answered bool) {
	res := dc.Result
	if res == nil {
		return []Row{notReportedRow(dc, ReasonNotAnswered, nil)}, ReasonNotAnswered, false
	}
	readAt := observedAt(res)
	if in.Right == RightAbsent {
		// Case (c): whatever came back, every DC row is Not reported, none Healthy. The coverage reason is the right.
		return []Row{notReportedRow(dc, ReasonRightNotGranted, readAt)}, ReasonRightNotGranted, false
	}
	st := res.GetState()
	if st == nil {
		return []Row{notReportedRow(dc, ReasonNotAnswered, readAt)}, ReasonNotAnswered, false
	}
	kind := inboundOutcome(st)
	switch kind {
	case connectorv1.OutcomeKind_RETURNED:
	case connectorv1.OutcomeKind_DECODE_FAILED:
		return []Row{notReportedRow(dc, ReasonUndecodable, readAt)}, ReasonUndecodable, false
	default:
		// NOT_RETURNED, PERMISSION_DENIED, unspecified or missing: the DC said nothing.
		reason := ReasonNotReturned
		if in.Right != RightGranted {
			reason = ReasonRightNotGranted
		}
		return []Row{notReportedRow(dc, reason, readAt)}, reason, false
	}
	if len(st.GetNeighbors()) == 0 {
		// Case (d): an empty list with the right not verified as granted is Not reported, not "no partners".
		if in.Right != RightGranted {
			return []Row{notReportedRow(dc, ReasonRightNotGranted, readAt)}, ReasonRightNotGranted, false
		}
		// Right granted: the DC answered, so it counts toward "Read from N of M". The status stays not_reported:
		// a DC with no inbound partners has nothing to be healthy about.
		row := notReportedRow(dc, NoteNoInboundPartners, readAt)
		return []Row{row}, "", true
	}
	for _, n := range st.GetNeighbors() {
		rows = append(rows, neighborRow(in, dc, n, readAt))
	}
	return rows, "", true
}

func inboundOutcome(st *connectorv1.ReplicationState) connectorv1.OutcomeKind {
	for _, a := range st.GetAttributes() {
		if a.GetAttribute() == connectorv1.ReplicationAttribute_REPLICATION_ATTRIBUTE_INBOUND_NEIGHBORS {
			return a.GetKind()
		}
	}
	return connectorv1.OutcomeKind_OUTCOME_KIND_UNSPECIFIED
}

func observedAt(res *connectorv1.ReplicationDcResult) *time.Time {
	return timeOf(res.GetObserved().GetDcTime())
}

func neighborRow(in Input, dc DC, n *connectorv1.InboundNeighbor, readAt *time.Time) Row {
	row := Row{
		DomainController: Escape(dc.Host), Domain: Escape(dc.Domain),
		Partition: Escape(n.GetPartitionDisplayDn()), PartnerDC: Escape(n.GetSourceDnsHost()),
		Error: Escape(n.GetLastResultText()), ReadAt: readAt,
	}
	if n.LastResultWin32 != nil {
		v := n.GetLastResultWin32()
		row.ErrorCode = &v
	}
	if n.ConsecutiveFailures != nil {
		v := n.GetConsecutiveFailures()
		row.Failures = &v
	}
	row.LastAttempt, _ = timeValue(n.GetLastAttempt())
	row.LastSuccess, row.NeverSucceeded = timeValue(n.GetLastSuccess())
	row.Status = statusOf(in, row)
	row.Risk = riskOf(in, row)
	return row
}

// statusOf: failing on consecutive failures or a last success older than the failing threshold (never succeeded
// counts as older); warning between the thresholds; healthy only when the failures count and the last success are
// both known and good. A value the DC did not return makes the row not_reported, never healthy.
func statusOf(in Input, r Row) Status {
	if r.Failures != nil && *r.Failures > 0 {
		return Failing
	}
	if r.NeverSucceeded {
		return Failing
	}
	if r.Failures == nil || r.LastSuccess == nil {
		return NotReported
	}
	age := in.Now.Sub(*r.LastSuccess)
	switch {
	case age > in.Thresholds.Failing:
		return Failing
	case age > in.Thresholds.Warning:
		return Warning
	}
	return Healthy
}

func riskOf(in Input, r Row) Risk {
	if in.TombstoneLifetime <= 0 {
		return RiskNotReported
	}
	if r.NeverSucceeded {
		return RiskAtRisk
	}
	if r.LastSuccess == nil {
		return RiskNotReported
	}
	if in.Now.Sub(*r.LastSuccess) > in.TombstoneLifetime {
		return RiskAtRisk
	}
	return RiskNoIndication
}
