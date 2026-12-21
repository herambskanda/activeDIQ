package rights

import (
	"context"
	"encoding/hex"
	"errors"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/skenzeriq/activediq/internal/connector/ad"
	"github.com/skenzeriq/activediq/internal/connector/tier0"
	adguid "github.com/skenzeriq/activediq/internal/directory/attr/guid"
	v1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

const (
	famR3 = v1.RightsFamily_RIGHTS_FAMILY_AD_R3_USER_LIFECYCLE
	famR5 = v1.RightsFamily_RIGHTS_FAMILY_AD_R5_PASSWORD_RESET
	famR7 = v1.RightsFamily_RIGHTS_FAMILY_AD_R7_COMPUTERS
)

// familyWorld resolves the classes R3 and R7 expect.
func familyWorld(t *testing.T) *world {
	t.Helper()
	w := newWorld(t)
	w.f.schemaClass("user")
	w.f.schemaClass("computer")
	return w
}

func (w *world) root(name string, aces ...tace) adguid.GUID {
	e, g := w.f.obj("OU="+name+",DC=lab,DC=test", "", nil, nil)
	w.putRaw(e, "nTSecurityDescriptor", [][]byte{sdBytes(daSID, append(aces, readReportsACEs()...)...)})
	return g
}

func missingFamily(r *ADResult) []Finding {
	var out []Finding
	for _, f := range r.Findings {
		if f.Code == CodeMissingFamily {
			out = append(out, f)
		}
	}
	return out
}

func evidence(r *ADResult) []string {
	var out []string
	for _, e := range r.FamilyEvidence {
		out = append(out, e.Family.String()+"@"+guidText(e.Root))
	}
	return out
}

func outcomes(r *ADResult) map[string]v1.RootOutcome {
	out := map[string]v1.RootOutcome{}
	for _, e := range r.RootEvaluations {
		out[guidText(e.Root)] = e.Outcome
	}
	return out
}

func TestMissingFingerprintDistinguishesFamilyAndRight(t *testing.T) {
	w := familyWorld(t)
	g := w.root("Managed")
	r := w.run(t, ADInput{ManagedRoots: []adguid.GUID{g}, EnabledFamilies: []v1.RightsFamily{famR3, famR5, famR7}})
	m := missingFamily(r)
	// R3: create and delete child of user. R5: reset password. R7: create computer, reset password.
	if len(m) != 5 {
		t.Fatalf("missing x%d: %v", len(m), codes(r))
	}
	seen := map[string]bool{}
	for _, f := range m {
		seen[string(f.Fingerprint)] = true
		typ := guidText(f.Right.GetAd().GetObjectType())
		want := f.Family.String() + "/" + f.Right.GetAd().GetKind().String() + "/" + typ
		if f.Qualifier != want || !slices.Equal(f.Fingerprint, Fingerprint(f.RightsFinding, want)) {
			t.Errorf("qualifier %q, want %q", f.Qualifier, want)
		}
	}
	if len(seen) != 5 {
		t.Fatalf("%d distinct fingerprints of 5", len(seen))
	}
}

func TestMissingFindingsDedupe(t *testing.T) {
	w := familyWorld(t)
	g := w.root("Managed")
	one := w.run(t, ADInput{ManagedRoots: []adguid.GUID{g}, EnabledFamilies: []v1.RightsFamily{famR3}})
	// The same root twice is one root: one finding per exposure, one evidence row, one outcome.
	r := w.run(t, ADInput{ManagedRoots: []adguid.GUID{g, g}, EnabledFamilies: []v1.RightsFamily{famR3, famR3}})
	if len(missingFamily(r)) != len(missingFamily(one)) || len(r.RootEvaluations) != 1 || len(r.FamilyEvidence) != 1 {
		t.Fatalf("missing %d, roots %v, evidence %v", len(missingFamily(r)), r.RootEvaluations, evidence(r))
	}
	seen := map[string]bool{}
	for _, f := range r.Findings {
		if seen[string(f.Fingerprint)] {
			t.Fatalf("duplicate fingerprint: %s", f.Code)
		}
		seen[string(f.Fingerprint)] = true
	}
	// add itself collapses a repeat, whatever the loops above do.
	c := &adCheck{}
	for range 2 {
		c.add(proto.CloneOf(missingFamily(one)[0].RightsFinding), g, "")
	}
	if len(c.out) != 1 {
		t.Fatalf("add kept %d copies", len(c.out))
	}
}

// Golden values taken from main before the MISSING qualifier changed.
func TestDeletedMissingFingerprintGolden(t *testing.T) {
	const (
		oldValue = "31f1d16dfc96fcd56b1f8fa9d2c731a3b9cf07efc6f92cdf597931a40fc82775" // qualifier deleted_objects
		newValue = "dd12a2a66f3b11a5d1acf5605d9c8a9faebcf70106843724880349a6d9604a21"
	)
	d := newDeletedWorld(t, nil)
	f := deletedFindings(d.run(t, true))
	if len(f) != 1 {
		t.Fatalf("%v", f)
	}
	const q = "RIGHTS_FAMILY_AD_R9_RECYCLE_BIN_RESTORE/AD_RIGHT_KIND_LIST_CONTENTS/"
	if got := hex.EncodeToString(Fingerprint(f[0].RightsFinding, "deleted_objects")); got != oldValue {
		t.Errorf("old recipe drifted: %s", got)
	}
	if got := hex.EncodeToString(f[0].Fingerprint); got != newValue || f[0].Qualifier != q {
		t.Errorf("fingerprint %s qualifier %q", got, f[0].Qualifier)
	}
}

func TestV8FingerprintsUnchanged(t *testing.T) {
	w := newWorld(t)
	head := guidN(7)
	w.f.fail[head.String()] = &ad.Error{Code: ad.CodeInsufficientRights}
	r := w.run(t, ADInput{ManagedDomains: []adguid.GUID{head}})
	check := func(r *ADResult, code string, want ...string) {
		t.Helper()
		var got []string
		for _, f := range r.Findings {
			if f.Code != code {
				continue
			}
			if f.Severity != v1.FindingSeverity_FINDING_SEVERITY_BLOCK || f.Check != v8 {
				t.Errorf("%s no longer blocks", code)
			}
			got = append(got, hex.EncodeToString(f.Fingerprint))
		}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s: %v", code, got)
		}
	}
	check(r, CodeMissingRead, "7f6b00192685fc98b0c3dac0074c6bc51034776e96be6f453d908d88df1b243f")
	w = newWorld(t)
	ou, ouG := w.f.obj("OU=Managed,DC=lab,DC=test", "", nil, nil)
	w.putRaw(ou, "nTSecurityDescriptor", [][]byte{sdBytes(daSID)})
	check(w.run(t, ADInput{ManagedRoots: []adguid.GUID{ouG}}), CodeMissingReports,
		"991654fe345c395649e43df2f4f6db4a1b6064476d457cc31f227ebc83bffc2b",
		"9c629b52049ffc3247b949c9966e6a5d53e22b31972c2845556e7343801fa4bf",
		"732c7615b62e10478edb641f796ebf571f75e711025ab4c9ffd323a9dc04c537",
		"bd70bf739661140e8c85ff2e26a6b0495f017cd3e0cb098924bbfe1c8d4ccd46",
		"b17b194db2028e121bd6aa964780cb8a3570bcbb9c159e746eb18c1596f6d4c0",
		"687e95f9bff6aff507dca5fe85f22bc6da311cfd1f05d7cc6dedc5c9cc0af245")
}

func TestV8ReportsNoRootIsNotChecked(t *testing.T) {
	w := newWorld(t)
	// A head whose DACL would fail the reports check: it is no longer read in its place.
	w.putRaw(w.f.byGUID[guidN(7).String()], "nTSecurityDescriptor", [][]byte{sdBytes(daSID)})
	r := w.run(t, ADInput{ManagedDomains: []adguid.GUID{guidN(7)}})
	if len(r.Findings) != 1 {
		t.Fatalf("want one visible finding: %v", codes(r))
	}
	f := r.Findings[0]
	if f.Code != "v8.reports_not_checked" || f.Check != v8 || f.Kind != v1.FindingKind_FINDING_KIND_COULD_NOT_VERIFY ||
		f.Severity != v1.FindingSeverity_FINDING_SEVERITY_INFO || f.Object != nil || len(f.Fingerprint) != 32 {
		t.Fatalf("finding shape: %v", f.RightsFinding)
	}
	// INFO closes nothing: V8 passes and the write gate stays as V7 decides.
	if r.Verdict != v1.VerificationVerdict_VERIFICATION_VERDICT_PASS || r.Checks[1].Outcome != v1.CheckOutcome_CHECK_OUTCOME_PASS || !r.WriteGateOpenable {
		t.Fatalf("%v %v", r.Verdict, r.Checks)
	}
}

func TestV9Tier0RootGivesNoEvidence(t *testing.T) {
	w := familyWorld(t)
	r := w.run(t, ADInput{ManagedRoots: []adguid.GUID{w.t0G}, EnabledFamilies: []v1.RightsFamily{famR3}})
	if len(r.FamilyEvidence) != 0 || outcomes(r)[w.t0G.String()] != v1.RootOutcome_ROOT_OUTCOME_TIER0_SKIPPED {
		t.Fatalf("evidence %v roots %v", evidence(r), r.RootEvaluations)
	}
	n := 0
	for _, f := range r.Findings {
		if f.Code == "v9.root_tier0_skipped" && guidText(f.Object) == w.t0G.String() && len(f.Fingerprint) == 32 &&
			f.Severity == v1.FindingSeverity_FINDING_SEVERITY_WARN {
			n++
		}
	}
	if n != 1 || r.Verdict != v1.VerificationVerdict_VERIFICATION_VERDICT_PASS {
		t.Fatalf("skip must be visible and not block: %v %v", r.Verdict, codes(r))
	}
}

func TestRootEvaluationsAndFamilyEvidence(t *testing.T) {
	w := familyWorld(t)
	held := w.root("Held", tace{mask: dsFullControl, flags: aceFlagContainerInherit, trustee: idSIDt})
	lacking := w.root("Lacking")
	denied := w.root("Denied")
	w.f.fail[denied.String()] = &ad.Error{Code: ad.CodeInsufficientRights}
	_, noSD := w.f.obj("OU=NoSD,DC=lab,DC=test", "", nil, nil)
	gone := adguid.GUID{0xde, 0xad}
	r := w.run(t, ADInput{ManagedRoots: []adguid.GUID{held, lacking, denied, noSD, gone}, EnabledFamilies: []v1.RightsFamily{famR3, famR5}})
	want := map[string]v1.RootOutcome{
		held.String(): v1.RootOutcome_ROOT_OUTCOME_EVALUATED, lacking.String(): v1.RootOutcome_ROOT_OUTCOME_EVALUATED,
		denied.String(): v1.RootOutcome_ROOT_OUTCOME_UNREADABLE, noSD.String(): v1.RootOutcome_ROOT_OUTCOME_UNREADABLE,
		gone.String(): v1.RootOutcome_ROOT_OUTCOME_NOT_FOUND,
	}
	got := outcomes(r)
	if len(got) != len(want) || len(r.RootEvaluations) != len(want) {
		t.Fatalf("roots %v", r.RootEvaluations)
	}
	for g, o := range want {
		if got[g] != o {
			t.Errorf("%s: %v, want %v", g, got[g], o)
		}
		if !slices.ContainsFunc(r.Findings, func(f Finding) bool { return guidText(f.Object) == g }) && g != held.String() {
			t.Errorf("%s: no visible finding", g)
		}
	}
	wantEv := []string{famR3.String() + "@" + held.String(), famR5.String() + "@" + held.String(),
		famR3.String() + "@" + lacking.String(), famR5.String() + "@" + lacking.String()}
	ev := evidence(r)
	slices.Sort(ev)
	slices.Sort(wantEv)
	if !slices.Equal(ev, wantEv) {
		t.Fatalf("evidence %v", ev)
	}
}

func TestNoEvidenceWhenNotJudged(t *testing.T) {
	// A family whose expectations the schema lacks (none of R4's attributes here) is not
	// judged: no evidence, though the root's DACL was read.
	w := newWorld(t)
	g := w.root("Managed")
	r := w.run(t, ADInput{ManagedRoots: []adguid.GUID{g}, EnabledFamilies: []v1.RightsFamily{v1.RightsFamily_RIGHTS_FAMILY_AD_R4_ACCOUNT_STATE}})
	if len(r.FamilyEvidence) != 0 {
		t.Fatalf("evidence %v", evidence(r))
	}
	// Without the tier0 set nothing says the root is not tier0: no evidence, not evaluated.
	w = familyWorld(t)
	g = w.root("Managed")
	w.setTokens()
	res, err := VerifyAD(context.Background(), w.f, ADInput{Identity: w.idRef(t), ManagedRoots: []adguid.GUID{g},
		EnabledFamilies: []v1.RightsFamily{famR3},
		Snapshot:        func(context.Context) (*tier0.ADSet, error) { return nil, errors.New("snapshot") }})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.FamilyEvidence) != 0 || outcomes(res)[g.String()] != v1.RootOutcome_ROOT_OUTCOME_UNREADABLE {
		t.Fatalf("evidence %v roots %v", evidence(res), res.RootEvaluations)
	}
}

func TestR9JudgedOnDomainHeads(t *testing.T) {
	headTier0 := func(d *deletedWorld) *ADResult {
		d.set.Add(d.head, tier0.C1) // a head is tier0 and R9 is judged on it all the same
		return d.run(t, true)
	}
	r := headTier0(newDeletedWorld(t, grantSD(sidSystem)))
	want := r9.String() + "@" + guidN(7).String()
	if ev := evidence(r); len(ev) != 1 || ev[0] != want || len(r.RootEvaluations) != 0 {
		t.Fatalf("evidence %v roots %v", evidence(r), r.RootEvaluations)
	}
	// Either read denied: no evidence, and a missing finding.
	r = headTier0(newDeletedWorld(t, nil))
	if len(r.FamilyEvidence) != 0 || len(missingFamily(r)) == 0 {
		t.Fatalf("deleted objects denied: %v %v", evidence(r), codes(r))
	}
	d := newDeletedWorld(t, grantSD(sidSystem))
	d.f.fail[d.head.String()] = &ad.Error{Code: ad.CodeInsufficientRights}
	r = d.run(t, true)
	if len(r.FamilyEvidence) != 0 || count(r, CodeMissingRead) == 0 {
		t.Fatalf("head denied: %v %v", evidence(r), codes(r))
	}
	// A broken descriptor of either object is no evidence.
	r = newDeletedWorld(t, []byte{1, 2, 3}).run(t, true)
	if len(r.FamilyEvidence) != 0 {
		t.Fatalf("undecodable: %v", evidence(r))
	}
	// Restore off: no R9 evidence.
	r = newDeletedWorld(t, grantSD(sidSystem)).run(t, false)
	if len(r.FamilyEvidence) != 0 {
		t.Fatalf("restore off: %v", evidence(r))
	}
}
