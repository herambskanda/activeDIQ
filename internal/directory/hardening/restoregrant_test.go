package hardening_test

import (
	"encoding/binary"
	"errors"
	"testing"

	adguid "github.com/skenzeriq/activediq/internal/directory/attr/guid"
	"github.com/skenzeriq/activediq/internal/directory/attr/sid"
	"github.com/skenzeriq/activediq/internal/directory/hardening"
	"github.com/skenzeriq/activediq/internal/directory/sd"
)

const (
	dom     = "S-1-5-21-1-2-3"
	grpSID  = dom + "-2001"
	system  = "S-1-5-18"
	admins  = "S-1-5-32-544"
	allMask = 0x000F01FF
)

func mustSID(t *testing.T, s string) sid.SID {
	t.Helper()
	v, err := sid.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

type ace struct {
	mask    uint32
	flags   byte
	trustee string
}

// baseSD is a container descriptor as a DC stores it: owner, DACL of plain allow ACEs.
func baseSD(t *testing.T, owner string, aces ...ace) sd.SD {
	t.Helper()
	return baseSDControl(t, 0x8004, owner, aces...)
}

// baseSDControl is baseSD with an explicit control word (0x9004 adds SE_DACL_PROTECTED, the stock
// state of CN=Deleted Objects: without it the container would inherit from the domain head).
func baseSDControl(t *testing.T, control uint16, owner string, aces ...ace) sd.SD {
	t.Helper()
	var acl []byte
	for _, a := range aces {
		s := mustSID(t, a.trustee).Bytes()
		h := []byte{0, a.flags, 0, 0}
		binary.LittleEndian.PutUint16(h[2:], uint16(8+len(s)))
		h = binary.LittleEndian.AppendUint32(h, a.mask)
		acl = append(acl, append(h, s...)...)
	}
	o := mustSID(t, owner).Bytes()
	hdr := []byte{2, 0, 0, 0, 0, 0, 0, 0}
	binary.LittleEndian.PutUint16(hdr[2:], uint16(8+len(acl)))
	binary.LittleEndian.PutUint16(hdr[4:], uint16(len(aces)))
	raw := make([]byte, 20)
	raw[0] = 1
	binary.LittleEndian.PutUint16(raw[2:], control)
	binary.LittleEndian.PutUint32(raw[4:], 20)
	binary.LittleEndian.PutUint32(raw[16:], uint32(20+len(o)))
	raw = append(append(append(raw, o...), hdr...), acl...)
	s, err := sd.Decode(sd.Raw(raw))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func defaultBase(t *testing.T) sd.SD {
	return baseSD(t, admins, ace{allMask, 0, system}, ace{allMask, 0, admins})
}

func input(t *testing.T, base sd.SD) hardening.RestoreInput {
	return hardening.RestoreInput{Domain: adguid.GUID{1, 2, 3}, DomainSID: mustSID(t, dom), Group: mustSID(t, grpSID), Base: base}
}

func writeOf(t *testing.T, p hardening.RestoreGrantPlan) sd.OwnerResetWrite {
	t.Helper()
	if len(p.Steps) != 2 || p.Steps[0].Kind != hardening.StepTakeOwnership || p.Steps[1].Kind != hardening.StepWriteOwnerAndDACL {
		t.Fatalf("steps: %+v", p.Steps)
	}
	w := p.Steps[1].Write
	if !w.Valid() {
		t.Fatal("invalid write")
	}
	return w
}

// TM-F-RIGHTS case (e): the wizard's restore output is exactly one ACE, LC|RC, no inheritance flags,
// trustee the dedicated group, plus the owner reset to SYSTEM; never Read Property, generic rights
// or an inheritable ACE.
func TestRestoreGrantIsExactlyOneLCRCACEAndSystemOwner(t *testing.T) {
	base := defaultBase(t)
	p, err := hardening.PlanRestoreGrant(input(t, base))
	if err != nil {
		t.Fatal(err)
	}
	w := writeOf(t, p)
	got, err := sd.Decode(w.Value())
	if err != nil {
		t.Fatal(err)
	}
	if !got.HasOwner || got.Owner.String() != system {
		t.Fatalf("owner %v", got.Owner)
	}
	if got.HasGroup || got.SACL.Kind != sd.Absent || got.DACL.Kind != sd.List || len(got.Anomalies) != 0 {
		t.Fatalf("group/sacl/dacl framing: %+v", got)
	}
	if len(got.DACL.ACEs) != len(base.DACL.ACEs)+1 {
		t.Fatalf("%d ACEs, want %d", len(got.DACL.ACEs), len(base.DACL.ACEs)+1)
	}
	// every base ACE survives byte for byte; the remaining one is the grant.
	kept := map[string]int{}
	for _, a := range base.DACL.ACEs {
		kept[string(a.Raw)]++
	}
	var added []sd.ACE
	for _, a := range got.DACL.ACEs {
		if kept[string(a.Raw)] > 0 {
			kept[string(a.Raw)]--
			continue
		}
		added = append(added, a)
	}
	if len(added) != 1 {
		t.Fatalf("added %d ACEs", len(added))
	}
	a := added[0]
	if a.Kind != sd.Basic || a.Type != sd.TypeAccessAllowed || a.Mask != sd.MaskListContents|sd.MaskReadControl ||
		a.Flags != 0 || a.Trustee.String() != grpSID || a.ObjectType != nil || a.InheritedObjectType != nil {
		t.Fatalf("grant ACE: %+v", a)
	}
	if a.Mask&(sd.MaskReadProp|0xF0000000) != 0 {
		t.Fatalf("read property or generic bits: %#x", a.Mask)
	}
	// the control is owner and DACL, critical.
	c := w.Control()
	if c.OID != sd.SDFlagsOID || !c.Critical || string(c.Value) != string([]byte{0x30, 0x03, 0x02, 0x01, 0x05}) {
		t.Fatalf("control %+v", c)
	}
	if w.ObjectGUID() != (adguid.GUID{1, 2, 3}) || w.BaseDigest() != sd.DigestDACL(base) {
		t.Fatal("plan not keyed to the domain and base")
	}
}

func TestRestoreRemovalDropsOnlyTheGrantAndResetsOwner(t *testing.T) {
	base := baseSD(t, grpSID, ace{allMask, 0, system}, ace{allMask, 0, admins}, ace{hardening.RestoreGrantMask, 0, grpSID})
	p, err := hardening.PlanRestoreRemoval(input(t, base))
	if err != nil {
		t.Fatal(err)
	}
	got, err := sd.Decode(writeOf(t, p).Value())
	if err != nil {
		t.Fatal(err)
	}
	if got.Owner.String() != system || len(got.DACL.ACEs) != 2 {
		t.Fatalf("owner %v, %d ACEs", got.Owner, len(got.DACL.ACEs))
	}
	for _, a := range got.DACL.ACEs {
		if a.Trustee.String() == grpSID {
			t.Fatal("grant still present")
		}
	}
	if len(p.Preview.Removed) != 1 || p.Preview.Removed[0] != 2 {
		t.Fatalf("preview %+v", p.Preview)
	}
}

// The stock container DACL is protected (PD); the plan must keep the flag in both directions.
func TestPlansKeepTheProtectedDACLFlag(t *testing.T) {
	const protected = 0x1000
	base := baseSDControl(t, 0x9004, system, ace{allMask, 0, system}, ace{allMask, 0, admins})
	p, err := hardening.PlanRestoreGrant(input(t, base))
	if err != nil {
		t.Fatal(err)
	}
	got, err := sd.Decode(writeOf(t, p).Value())
	if err != nil {
		t.Fatal(err)
	}
	if got.Control&protected == 0 {
		t.Fatalf("grant dropped the protected flag: %#x", got.Control)
	}
	granted := baseSDControl(t, 0x9004, admins, ace{allMask, 0, system}, ace{allMask, 0, admins}, ace{hardening.RestoreGrantMask, 0, grpSID})
	r, err := hardening.PlanRestoreRemoval(input(t, granted))
	if err != nil {
		t.Fatal(err)
	}
	got, err = sd.Decode(writeOf(t, r).Value())
	if err != nil {
		t.Fatal(err)
	}
	if got.Control&protected == 0 || got.Owner.String() != system {
		t.Fatalf("removal: control %#x owner %v", got.Control, got.Owner)
	}
}

func TestRestorePlansRefuse(t *testing.T) {
	granted := baseSD(t, admins, ace{allMask, 0, system}, ace{allMask, 0, admins}, ace{hardening.RestoreGrantMask, 0, grpSID})
	in := input(t, granted)
	if _, err := hardening.PlanRestoreGrant(in); !errors.Is(err, hardening.ErrAlreadyGranted) {
		t.Fatalf("grant twice: %v", err)
	}
	if _, err := hardening.PlanRestoreRemoval(input(t, defaultBase(t))); !errors.Is(err, hardening.ErrNoGrantACE) {
		t.Fatalf("remove nothing: %v", err)
	}
	// an inheritable or wider ACE for the group is not "the grant": the removal does not touch it.
	wide := baseSD(t, admins, ace{allMask, 0, system}, ace{allMask, 0, admins}, ace{hardening.RestoreGrantMask | sd.MaskReadProp, 0, grpSID}, ace{hardening.RestoreGrantMask, sd.FlagContainerInherit, grpSID})
	if _, err := hardening.PlanRestoreRemoval(input(t, wide)); !errors.Is(err, hardening.ErrNoGrantACE) {
		t.Fatalf("non-exact ACE removed: %v", err)
	}
	in = input(t, defaultBase(t))
	in.Domain = adguid.GUID{}
	if _, err := hardening.PlanRestoreGrant(in); !errors.Is(err, hardening.ErrNoDomain) {
		t.Fatalf("no domain: %v", err)
	}
	for _, s := range []string{"S-1-1-0", "S-1-5-11", system, admins, "S-1-5-32-545", "S-1-5-32-554",
		"S-1-2-0", "S-1-5-6", "S-1-5-80-0", "S-1-5-9", "S-1-5-32-555", "S-1-5-32-580", "S-1-5-32-573", "S-1-5-32-552", "S-1-5-32-547", "S-1-5-32",
		dom + "-512", dom + "-513", dom + "-515", dom + "-519", dom + "-500", dom + "-521",
		dom + "-498", dom + "-517", dom + "-525", dom + "-526", dom + "-527", dom + "-999",
		"S-1-5-21-9-8-7-2001", // another domain's group
		dom + "-5-2001",       // six sub-authorities
		"S-1-5-21-1-2-2001"} { // four sub-authorities
		in := input(t, defaultBase(t))
		in.Group = mustSID(t, s)
		if _, err := hardening.PlanRestoreGrant(in); !errors.Is(err, hardening.ErrGroupNotAllowed) {
			t.Fatalf("trustee %s accepted: %v", s, err)
		}
		if _, err := hardening.PlanRestoreRemoval(in); !errors.Is(err, hardening.ErrGroupNotAllowed) {
			t.Fatalf("removal trustee %s accepted: %v", s, err)
		}
	}
	// the planned domain is required.
	in = input(t, defaultBase(t))
	in.DomainSID = sid.SID{}
	if _, err := hardening.PlanRestoreGrant(in); !errors.Is(err, hardening.ErrGroupNotAllowed) {
		t.Fatalf("missing DomainSID: %v", err)
	}
	// a group of the planned domain with an administrator-created RID is the one accepted shape.
	in = input(t, defaultBase(t))
	in.Group = mustSID(t, dom+"-1000")
	if _, err := hardening.PlanRestoreGrant(in); err != nil {
		t.Fatalf("RID 1000 refused: %v", err)
	}
	in = input(t, defaultBase(t))
	in.Group = sid.SID{}
	if _, err := hardening.PlanRestoreGrant(in); !errors.Is(err, hardening.ErrGroupNotAllowed) {
		t.Fatalf("zero SID: %v", err)
	}
}

func TestZeroValuesAreInvalid(t *testing.T) {
	var w sd.OwnerResetWrite
	if w.Valid() || w.Value() != nil {
		t.Fatal("zero OwnerResetWrite must be invalid and empty")
	}
}
