package rights

import (
	"bytes"
	"testing"

	adguid "github.com/skenzeriq/activediq/internal/directory/attr/guid"
	v1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// T-2069: R10/R11 missing-right expectations, the named degraded result, and the DM-24.I4 value.
func r10r11World(t *testing.T, trustee string, withRight bool) (*world, adguid.GUID, adguid.GUID) {
	w := newWorld(t)
	lapsG := w.f.schemaAttr("msLAPS-Password", 0x298)
	fveG := w.f.schemaAttr("msFVE-RecoveryPassword", 0x298)
	ou, ouG := w.f.obj("OU=Managed,DC=lab,DC=test", "", nil, nil)
	var aces []tace
	if withRight {
		aces = []tace{
			{mask: dsControlAccess, objType: &lapsG, flags: 0x02, trustee: trustee},
			{mask: dsControlAccess, objType: &fveG, flags: 0x02, trustee: trustee},
		}
	}
	w.putRaw(ou, "nTSecurityDescriptor", [][]byte{sdBytes(daSID, aces...)})
	return w, ouG, lapsG
}

var r10r11Fams = []v1.RightsFamily{v1.RightsFamily_RIGHTS_FAMILY_AD_R10_LAPS_READ, v1.RightsFamily_RIGHTS_FAMILY_AD_R11_BITLOCKER_READ}

func TestR10R11MissingIsNamedAndFingerprinted(t *testing.T) {
	w, ouG, lapsG := r10r11World(t, "S-1-5-11", false)
	r := w.run(t, ADInput{ManagedRoots: []adguid.GUID{ouG}, EnabledFamilies: r10r11Fams})
	got := map[v1.RightsFamily]*v1.RightsFinding{}
	_ = lapsG
	for _, f := range r.Findings {
		if fam, ok := MissingReadRight(f.RightsFinding); ok {
			got[fam] = f.RightsFinding
		}
	}
	if len(got) != 2 {
		t.Fatalf("want R10 and R11 named missing, got %v", codes(r))
	}
	f10, f11 := got[v1.RightsFamily_RIGHTS_FAMILY_AD_R10_LAPS_READ], got[v1.RightsFamily_RIGHTS_FAMILY_AD_R11_BITLOCKER_READ]
	if len(f10.GetFingerprint()) != 32 || len(f11.GetFingerprint()) != 32 || bytes.Equal(f10.GetFingerprint(), f11.GetFingerprint()) {
		t.Fatalf("fingerprints missing or not distinct: %x %x", f10.GetFingerprint(), f11.GetFingerprint())
	}
	// the same exposure in a second run has the same value
	w2, ouG2, _ := r10r11World(t, "S-1-5-11", false)
	r2 := w2.run(t, ADInput{ManagedRoots: []adguid.GUID{ouG2}, EnabledFamilies: r10r11Fams})
	for _, f := range r2.Findings {
		if fam, ok := MissingReadRight(f.RightsFinding); ok && fam == v1.RightsFamily_RIGHTS_FAMILY_AD_R10_LAPS_READ && f.Object == f10.Object && !bytes.Equal(f.Fingerprint, f10.Fingerprint) {
			t.Fatal("fingerprint unstable across runs")
		}
	}
}

func TestR10R11HeldRightIsNotMissing(t *testing.T) {
	// Authenticated Users is a logon SID the checker holds implicitly.
	w, ouG, _ := r10r11World(t, "S-1-5-11", true)
	r := w.run(t, ADInput{ManagedRoots: []adguid.GUID{ouG}, EnabledFamilies: r10r11Fams})
	for _, f := range r.Findings {
		if _, ok := MissingReadRight(f.RightsFinding); ok {
			t.Fatalf("false missing finding: %v", codes(r))
		}
	}
}

func TestR10R11AbsentSchemaAttributeNotExpected(t *testing.T) {
	w := newWorld(t)
	delete(w.f.attrs, "msfve-recoverypassword") // the world seeds it; this forest has no BitLocker schema
	ou, ouG := w.f.obj("OU=Managed,DC=lab,DC=test", "", nil, nil)
	w.putRaw(ou, "nTSecurityDescriptor", [][]byte{sdBytes(daSID)})
	r := w.run(t, ADInput{ManagedRoots: []adguid.GUID{ouG}, EnabledFamilies: r10r11Fams})
	if n := count(r, CodeMissingFamily); n != 0 {
		t.Fatalf("expected nothing for uninstalled flavour, got %d: %v", n, codes(r))
	}
}
