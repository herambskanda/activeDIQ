package rights

import (
	"errors"
	"testing"

	"github.com/skenzeriq/activediq/internal/connector/ad"
	adguid "github.com/skenzeriq/activediq/internal/directory/attr/guid"
	"github.com/skenzeriq/activediq/internal/directory/sd"
	v1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// R15 (b) findings (TM-D33 rule 5, TM-F-RIGHTS case (g)): the Deleted Objects descriptor is read once
// per managed domain through the (b2) seam and judged with the typed primitive.

const (
	restoreGrpSID = domS + "-2001"
	sidAdmins     = "S-1-5-32-544"
	sidAuthUsers  = "S-1-5-11"
	lcRC          = sd.MaskListContents | sd.MaskReadControl
)

var r9 = v1.RightsFamily_RIGHTS_FAMILY_AD_R9_RECYCLE_BIN_RESTORE

type deletedWorld struct {
	*world
	head adguid.GUID
}

func newDeletedWorld(t *testing.T, descriptor []byte) *deletedWorld {
	t.Helper()
	w := newWorld(t)
	w.tokens = append(w.tokens, restoreGrpSID)
	d := &deletedWorld{world: w, head: guidN(7)}
	// The R9 family also reads the head's own DACL (V9 missing-rights); give it one that grants everything.
	w.putRaw(w.f.byGUID[d.head.String()], "nTSecurityDescriptor", [][]byte{sdBytes(daSID, append(readReportsACEs(), tace{mask: dsFullControl, trustee: idSIDt})...)})
	if descriptor != nil {
		w.f.deleted[d.head.String()] = descriptor
	}
	return d
}

func (d *deletedWorld) run(t *testing.T, restore bool) *ADResult {
	t.Helper()
	in := ADInput{ManagedDomains: []adguid.GUID{d.head}}
	if restore {
		in.EnabledFamilies = []v1.RightsFamily{r9}
	}
	return d.world.run(t, in)
}

func deletedFindings(r *ADResult) []Finding {
	var out []Finding
	for _, f := range r.Findings {
		switch f.Code {
		case CodeDeletedGrantUnused, CodeDeletedBeyondLC, CodeDeletedOwner, CodeDeletedBroadPrincipal:
			out = append(out, f)
		case CodeMissingFamily:
			if f.Right.GetAd().GetKind() == v1.AdRightKind_AD_RIGHT_KIND_LIST_CONTENTS {
				out = append(out, f)
			}
		}
	}
	return out
}

func deletedCodes(r *ADResult) []string {
	var out []string
	for _, f := range deletedFindings(r) {
		out = append(out, f.Code)
	}
	return out
}

func wantCodes(t *testing.T, r *ADResult, want ...string) {
	t.Helper()
	got := deletedCodes(r)
	if len(got) != len(want) {
		t.Fatalf("findings %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] && !contains(got, want[i]) {
			t.Fatalf("findings %v, want %v", got, want)
		}
	}
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

func grantSD(owner string, extra ...tace) []byte {
	return sdBytes(owner, append([]tace{
		{mask: dsFullControl, trustee: sidSystem},
		{mask: dsFullControl, trustee: sidAdmins},
		{mask: lcRC, trustee: restoreGrpSID},
	}, extra...)...)
}

func TestR15bMissingWhenRestoreEnabledAndUnreadable(t *testing.T) {
	d := newDeletedWorld(t, nil)
	r := d.run(t, true)
	f := deletedFindings(r)
	if len(f) != 1 || f[0].Code != CodeMissingFamily || f[0].Kind != v1.FindingKind_FINDING_KIND_MISSING_RIGHT ||
		f[0].Severity != v1.FindingSeverity_FINDING_SEVERITY_WARN || f[0].Check != v9 {
		t.Fatalf("want one V9 MISSING_RIGHT warn: %v", deletedCodes(r))
	}
	ar := f[0].Right.GetAd()
	if ar.Kind != v1.AdRightKind_AD_RIGHT_KIND_LIST_CONTENTS || ar.AccessMask != sd.MaskListContents || f[0].Source.GetExpectedBy() != r9 || f[0].Family != r9 {
		t.Fatalf("right/source: %+v %+v", ar, f[0].Source)
	}
	if guidText(f[0].Object) != d.head.String() || len(f[0].Fingerprint) == 0 {
		t.Fatalf("object/fingerprint: %+v", f[0].RightsFinding)
	}
	if r.Verdict != v1.VerificationVerdict_VERIFICATION_VERDICT_PASS {
		t.Fatalf("a warn must not close the gate: %v %v", r.Verdict, codes(r))
	}
}

func TestR15bProvenGrantIsQuiet(t *testing.T) {
	d := newDeletedWorld(t, grantSD(sidSystem))
	r := d.run(t, true)
	wantCodes(t, r)
	if len(d.f.deletedReads) != 1 || d.f.deletedReads[0] != d.head.String() {
		t.Fatalf("one descriptor read per managed domain: %v", d.f.deletedReads)
	}
}

func TestR15bInheritOnlyAndDeniedGrantsAreNotProof(t *testing.T) {
	inh := newDeletedWorld(t, sdBytes(sidSystem, tace{mask: lcRC, flags: sd.FlagInheritOnly | sd.FlagContainerInherit, trustee: restoreGrpSID}))
	wantCodes(t, inh.run(t, true), CodeMissingFamily)
	deny := newDeletedWorld(t, sdBytes(sidSystem,
		tace{deny: true, mask: sd.MaskListContents, trustee: dusSID},
		tace{mask: lcRC, trustee: restoreGrpSID}))
	wantCodes(t, deny.run(t, true), CodeMissingFamily)
}

func TestR15bGrantPresentWhileRestoreOff(t *testing.T) {
	d := newDeletedWorld(t, grantSD(sidSystem))
	r := d.run(t, false)
	wantCodes(t, r, CodeDeletedGrantUnused)
	f := deletedFindings(r)[0]
	if f.Kind != v1.FindingKind_FINDING_KIND_EXCESSIVE_RIGHT || f.Severity != v1.FindingSeverity_FINDING_SEVERITY_WARN {
		t.Fatalf("kind/severity: %v %v", f.Kind, f.Severity)
	}
	if got := f.Source.GetAce().GetTrustee().GetValue(); string(got) == "" {
		t.Fatal("no trustee")
	}
	// restore off and the container unreadable is the default posture: nothing to say.
	wantCodes(t, newDeletedWorld(t, nil).run(t, false))
}

func TestR15bBeyondListContentsAndOwnership(t *testing.T) {
	// Read Property alongside LC|RC, on a trustee in the identity's own token.
	d := newDeletedWorld(t, grantSD(sidSystem, tace{mask: dsReadProp, trustee: idSIDt}))
	wantCodes(t, d.run(t, true), CodeDeletedBeyondLC)
	// WRITE_DAC through a group the identity belongs to.
	d2 := newDeletedWorld(t, grantSD(sidSystem, tace{mask: maskWriteDAC, trustee: restoreGrpSID}))
	r := d2.run(t, true)
	wantCodes(t, r, CodeDeletedBeyondLC)
	if k := deletedFindings(r)[0].Right.GetAd().Kind; k != v1.AdRightKind_AD_RIGHT_KIND_WRITE_DAC {
		t.Fatalf("kind %v", k)
	}
	// Ownership: both the excess and the not-SYSTEM owner.
	d3 := newDeletedWorld(t, grantSD(idSIDt))
	wantCodes(t, d3.run(t, true), CodeDeletedBeyondLC, CodeDeletedOwner)
	// A right granted to somebody else is not the identity's excess.
	d4 := newDeletedWorld(t, grantSD(sidSystem, tace{mask: dsFullControl, trustee: daSID}))
	wantCodes(t, d4.run(t, true))
}

func TestR15bBroadPrincipalsAndOwner(t *testing.T) {
	d := newDeletedWorld(t, grantSD(sidAdmins,
		tace{mask: sd.MaskListContents, trustee: sidAuthUsers},
		tace{mask: sd.MaskListContents, trustee: dusSID},
		tace{mask: sd.MaskListContents, trustee: sidPreWin2000},
		tace{mask: sd.MaskListContents, trustee: "S-1-1-0", flags: sd.FlagInheritOnly}, // inherit-only: not this object
		tace{mask: dsReadProp, trustee: sidAuthUsers}))                                 // not LC
	r := d.run(t, true)
	if n := count(r, CodeDeletedBroadPrincipal); n != 3 {
		t.Fatalf("broad x%d: %v", n, deletedCodes(r))
	}
	if n := count(r, CodeDeletedOwner); n != 1 {
		t.Fatalf("owner x%d: %v", n, deletedCodes(r))
	}
	for _, f := range deletedFindings(r) {
		if f.Severity != v1.FindingSeverity_FINDING_SEVERITY_WARN || f.Check != v9 {
			t.Fatalf("not a V9 warn: %s", f.Code)
		}
	}
}

// A child or second domain's Domain Users and Domain Computers are broad too: c.broadPrincipal knows
// only the connector identity's own domain.
func TestR15bBroadPrincipalsOfOtherDomains(t *testing.T) {
	const other = "S-1-5-21-900-901-902"
	d := newDeletedWorld(t, grantSD(sidSystem,
		tace{mask: sd.MaskListContents, trustee: other + "-513"},
		tace{mask: sd.MaskListContents, trustee: other + "-515"},
		tace{mask: sd.MaskListContents, trustee: other + "-1105"})) // an ordinary group: not broad
	if n := count(d.run(t, true), CodeDeletedBroadPrincipal); n != 2 {
		t.Fatalf("other-domain broad x%d", n)
	}
}

func TestR15bUnexpectedErrorsCouldNotVerify(t *testing.T) {
	d := newDeletedWorld(t, nil)
	d.f.deletedErr[d.head.String()] = ad.NewError(ad.CodeUnreachable)
	r := d.run(t, true)
	if r.Verdict == v1.VerificationVerdict_VERIFICATION_VERDICT_PASS || len(onlyKind(r, v1.FindingKind_FINDING_KIND_COULD_NOT_VERIFY)) == 0 {
		t.Fatalf("an unreachable DC is not a pass: %v", codes(r))
	}
	// A malformed descriptor too, and a plain error from the seam.
	d2 := newDeletedWorld(t, []byte{1, 0, 4})
	r2 := d2.run(t, true)
	if len(onlyKind(r2, v1.FindingKind_FINDING_KIND_COULD_NOT_VERIFY)) == 0 {
		t.Fatalf("malformed descriptor: %v", codes(r2))
	}
	d3 := newDeletedWorld(t, nil)
	d3.f.deletedErr[d3.head.String()] = errors.New("boom")
	if len(onlyKind(d3.run(t, false), v1.FindingKind_FINDING_KIND_COULD_NOT_VERIFY)) == 0 {
		t.Fatal("plain error must be COULD_NOT_VERIFY")
	}
}

func TestR15bFingerprintsDifferByExposure(t *testing.T) {
	d := newDeletedWorld(t, grantSD(sidAdmins,
		tace{mask: sd.MaskListContents, trustee: sidAuthUsers},
		tace{mask: sd.MaskListContents, trustee: dusSID}))
	seen := map[string]bool{}
	for _, f := range deletedFindings(d.run(t, true)) {
		k := string(f.Fingerprint)
		if seen[k] {
			t.Fatalf("two findings share a fingerprint: %s", f.Code)
		}
		seen[k] = true
	}
}
