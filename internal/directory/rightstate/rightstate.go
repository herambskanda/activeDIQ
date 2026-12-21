// Package rightstate decides, from the newest verification run and the connection's current managed
// roots, whether each write family and the manager/directReports read are verified (M2b-F11). It is pure:
// no database and no directory. Fail-closed: `verified` needs evidence, never the absence of a finding.
package rightstate

import (
	"time"

	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// State is what is known about one right. Only Verified opens anything.
type State string

// The states.
const (
	Verified   State = "verified"
	Missing    State = "missing"
	NotChecked State = "not_checked"
)

// restore is held on the domain naming-context head, not on the managed roots.
const restore = connectorv1.RightsFamily_RIGHTS_FAMILY_AD_R9_RECYCLE_BIN_RESTORE

// Evidence says the run judged a family's expectations on a root.
type Evidence struct {
	Family connectorv1.RightsFamily
	Root   string // canonical object GUID
}

// Run is what the newest verification says.
type Run struct {
	StartedAt       time.Time
	Failed          bool // a locate, transport, authentication, identity or topology failure
	Asked           []connectorv1.RightsFamily
	Evidence        []Evidence
	Roots           map[string]bool // managed root -> its DACL was evaluated
	MissingFamilies []connectorv1.RightsFamily
	ReadsAnswered   bool // the read-sufficiency check is pass or warn
	ReportsMissing  bool // a missing Read on directReports or manager
}

// Input is a connection's state now.
type Input struct {
	Run            *Run // nil if never verified
	Roots          []string
	RootsChangedAt *time.Time
	DomainHead     string // the domain naming-context head's GUID, or empty
	GateOpen       bool
	Stale          bool
}

// Families answers each family of want.
func Families(in Input, want []connectorv1.RightsFamily) map[connectorv1.RightsFamily]State {
	out := make(map[connectorv1.RightsFamily]State, len(want))
	for _, f := range want {
		out[f] = family(in, f)
	}
	return out
}

func family(in Input, f connectorv1.RightsFamily) State {
	r := in.Run
	if r == nil || !contains(r.Asked, f) {
		return NotChecked
	}
	roots := in.Roots
	if f == restore {
		roots = nil
		if in.DomainHead != "" {
			roots = []string{in.DomainHead}
		}
	}
	if len(roots) == 0 || (f != restore && !r.after(in.RootsChangedAt)) {
		return NotChecked
	}
	if contains(r.MissingFamilies, f) {
		return Missing
	}
	if r.Failed || in.Stale || !in.GateOpen || (f != restore && !r.evaluated(roots)) {
		return NotChecked
	}
	judged := make(map[string]bool, len(r.Evidence))
	for _, e := range r.Evidence {
		if e.Family == f {
			judged[e.Root] = true
		}
	}
	for _, g := range roots {
		if !judged[g] {
			return NotChecked
		}
	}
	return Verified
}

// Reports answers the read of directReports and manager over the managed roots. The write gate does not
// enter into it: it is a read right.
func Reports(in Input) State {
	r := in.Run
	switch {
	case r == nil || len(in.Roots) == 0 || !r.after(in.RootsChangedAt):
		return NotChecked
	case r.ReportsMissing:
		return Missing
	case r.Failed || in.Stale || !r.ReadsAnswered || !r.evaluated(in.Roots):
		return NotChecked
	}
	return Verified
}

// after reports that the run started no earlier than the last change of the roots.
func (r *Run) after(changed *time.Time) bool { return changed == nil || !r.StartedAt.Before(*changed) }

// evaluated reports that every root of now was evaluated, and so was every root the run was asked about.
func (r *Run) evaluated(now []string) bool {
	for _, ok := range r.Roots {
		if !ok {
			return false
		}
	}
	for _, g := range now {
		if !r.Roots[g] {
			return false
		}
	}
	return true
}

func contains(s []connectorv1.RightsFamily, f connectorv1.RightsFamily) bool {
	for _, x := range s {
		if x == f {
			return true
		}
	}
	return false
}
