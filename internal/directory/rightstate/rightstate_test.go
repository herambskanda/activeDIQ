package rightstate_test

import (
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/rightstate"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

const (
	r3 = connectorv1.RightsFamily_RIGHTS_FAMILY_AD_R3_USER_LIFECYCLE
	r4 = connectorv1.RightsFamily_RIGHTS_FAMILY_AD_R4_ACCOUNT_STATE
	r9 = connectorv1.RightsFamily_RIGHTS_FAMILY_AD_R9_RECYCLE_BIN_RESTORE

	ouA  = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	ouB  = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	head = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
)

var started = time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)

// good is a run that verified R3 and R4 on one root.
func good() rightstate.Input {
	return rightstate.Input{
		Roots: []string{ouA}, DomainHead: head, GateOpen: true,
		Run: &rightstate.Run{
			StartedAt: started, ReadsAnswered: true,
			Asked:    []connectorv1.RightsFamily{r3, r4},
			Roots:    map[string]bool{ouA: true},
			Evidence: []rightstate.Evidence{{Family: r3, Root: ouA}, {Family: r4, Root: ouA}},
		},
	}
}

func TestHealthFamilyStates(t *testing.T) {
	later := started.Add(time.Second)
	for name, tc := range map[string]struct {
		edit   func(*rightstate.Input)
		r3, r4 rightstate.State
	}{
		"verified":    {func(*rightstate.Input) {}, rightstate.Verified, rightstate.Verified},
		"r4 only":     {func(in *rightstate.Input) { in.Run.MissingFamilies = []connectorv1.RightsFamily{r3} }, rightstate.Missing, rightstate.Verified},
		"not asked":   {func(in *rightstate.Input) { in.Run.Asked = []connectorv1.RightsFamily{r4} }, rightstate.NotChecked, rightstate.Verified},
		"never run":   {func(in *rightstate.Input) { in.Run = nil }, rightstate.NotChecked, rightstate.NotChecked},
		"stale":       {func(in *rightstate.Input) { in.Stale = true }, rightstate.NotChecked, rightstate.NotChecked},
		"gate closed": {func(in *rightstate.Input) { in.GateOpen = false }, rightstate.NotChecked, rightstate.NotChecked},
		"run failed":  {func(in *rightstate.Input) { in.Run.Failed = true }, rightstate.NotChecked, rightstate.NotChecked},
		"older roots": {func(in *rightstate.Input) { in.RootsChangedAt = &later }, rightstate.NotChecked, rightstate.NotChecked},
		"root added":  {func(in *rightstate.Input) { in.Roots = []string{ouA, ouB} }, rightstate.NotChecked, rightstate.NotChecked},
		"no root":     {func(in *rightstate.Input) { in.Roots = nil }, rightstate.NotChecked, rightstate.NotChecked},
	} {
		in := good()
		tc.edit(&in)
		got := rightstate.Families(in, []connectorv1.RightsFamily{r3, r4})
		if got[r3] != tc.r3 || got[r4] != tc.r4 {
			t.Errorf("%s: r3=%s r4=%s, want %s %s", name, got[r3], got[r4], tc.r3, tc.r4)
		}
	}
}

// An empty root list, or a run that judged nothing, has no missing finding. Neither is verified.
func TestFamilyNotVerifiedWithoutEvidence(t *testing.T) {
	in := good()
	in.Run.Evidence = nil
	if got := rightstate.Families(in, []connectorv1.RightsFamily{r3})[r3]; got != rightstate.NotChecked {
		t.Fatalf("asked with no evidence = %s", got)
	}
}

func TestTwoRoots(t *testing.T) {
	two := func() rightstate.Input {
		in := good()
		in.Roots = []string{ouA, ouB}
		in.Run.Roots = map[string]bool{ouA: true, ouB: true}
		in.Run.Evidence = append(in.Run.Evidence, rightstate.Evidence{Family: r3, Root: ouB})
		return in
	}
	want := []connectorv1.RightsFamily{r3, r4}
	in := two()
	if got := rightstate.Families(in, want); got[r3] != rightstate.Verified || got[r4] != rightstate.NotChecked {
		t.Fatalf("all evaluated: %v (r4 has no evidence on the second root)", got)
	}
	// Tier-0 skipped or unreadable: even evidence on the other root verifies nothing.
	in = two()
	in.Run.Roots[ouB] = false
	if got := rightstate.Families(in, want); got[r3] != rightstate.NotChecked || got[r4] != rightstate.NotChecked {
		t.Fatalf("one root unevaluated: %v", got)
	}
	in = two()
	in.Run.MissingFamilies = []connectorv1.RightsFamily{r3}
	if got := rightstate.Families(in, want)[r3]; got != rightstate.Missing {
		t.Fatalf("evaluated root lacking the right = %s", got)
	}
}

func TestRestoreIsJudgedOnTheDomainHead(t *testing.T) {
	in := good()
	in.Roots = nil
	in.Run.Roots = nil
	in.Run.Asked = []connectorv1.RightsFamily{r9}
	in.Run.Evidence = []rightstate.Evidence{{Family: r9, Root: head}}
	if got := rightstate.Families(in, []connectorv1.RightsFamily{r9})[r9]; got != rightstate.Verified {
		t.Fatalf("r9 = %s", got)
	}
	in.DomainHead = ouA
	if got := rightstate.Families(in, []connectorv1.RightsFamily{r9})[r9]; got != rightstate.NotChecked {
		t.Fatalf("r9 with evidence on another object = %s", got)
	}
}

func TestReportsState(t *testing.T) {
	for name, tc := range map[string]struct {
		edit func(*rightstate.Input)
		want rightstate.State
	}{
		"verified":         {func(*rightstate.Input) {}, rightstate.Verified},
		"gate closed":      {func(in *rightstate.Input) { in.GateOpen = false }, rightstate.Verified},
		"missing":          {func(in *rightstate.Input) { in.Run.ReportsMissing = true }, rightstate.Missing},
		"no root":          {func(in *rightstate.Input) { in.Roots = nil }, rightstate.NotChecked},
		"reads unanswered": {func(in *rightstate.Input) { in.Run.ReadsAnswered = false }, rightstate.NotChecked},
		"root unread":      {func(in *rightstate.Input) { in.Run.Roots[ouA] = false }, rightstate.NotChecked},
		"never run":        {func(in *rightstate.Input) { in.Run = nil }, rightstate.NotChecked},
		"stale":            {func(in *rightstate.Input) { in.Stale = true }, rightstate.NotChecked},
		"run failed":       {func(in *rightstate.Input) { in.Run.Failed = true }, rightstate.NotChecked},
		"older roots": {func(in *rightstate.Input) {
			later := started.Add(time.Second)
			in.RootsChangedAt = &later
		}, rightstate.NotChecked},
	} {
		in := good()
		tc.edit(&in)
		if got := rightstate.Reports(in); got != tc.want {
			t.Errorf("%s: %s, want %s", name, got, tc.want)
		}
	}
}
