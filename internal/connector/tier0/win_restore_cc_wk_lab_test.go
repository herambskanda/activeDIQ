//go:build lab && windowslab

package tier0

// CC-WK-32..35, the Windows-lab (W) conformance cases for kind 6 OBJECT_RESTORE step 7
// (connector-contract §8.10.3 "Step 7 read mechanics for the deleted target", §9.8; TM-D33; T-1730,
// T-1736). Samba cannot prove any of them (kind 6 step 5): its deleted-object visibility differs and
// it keeps ghost members, so a Samba pass is not evidence for Windows.
//
//	CC-WK-32  grant check: no ACE -> INSUFFICIENT_RIGHTS naming List Contents, no target read;
//	          ACE -> Plan reads the R2 set; recycled/unknown GUID -> OBJECT_NOT_FOUND; RC returns the
//	          container's owner and DACL; the ACE survives the owner reset to SYSTEM.
//	CC-WK-33  absent attributes: a deny on each optional R2 attribute (and RP+RC on the object) before
//	          deletion -> UNKNOWN; an untouched user -> not tier0.
//	CC-WK-34  C2 from both sides; a build that drops control 2065 fails the first case.
//	CC-WK-35  classes and retention; inherited deny and LAPS no more readable than live.
//
// Run (Windows lab up, one dc1 session at a time):
//
//	go test -tags 'lab windowslab' ./internal/connector/tier0 -run 'TestWindowsLabCCWK3[2-5]' -v
//
// Run it under lab/windows/bin/with-dc1-lock. `make lab-test-connector-windows` does NOT run these
// cases: it runs only ./internal/connector/ad/ (see runbook windows-lab.md).
//
// A missing lab fails loudly (newWinLab), never skips. These cases change the DACL and owner of
// CN=Deleted Objects (lab only: it is the grant the product asks a customer to apply) and restore both
// in Cleanup; if a run is killed, `make windows-lab-reset` is the recovery. Each case begins by proving
// the connector account holds no List Contents on the container, so a dirty lab fails with that reason
// instead of passing vacuously.

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/skenzeriq/activediq/internal/directory/attr/guid"
	"github.com/skenzeriq/activediq/internal/directory/attr/sid"
	"github.com/skenzeriq/activediq/internal/directory/sd"
)

// rfix is one case's fixture: an OU, the Deleted Objects container (admin side), and the dedicated
// group the grant goes to.
type rfix struct {
	t    *testing.T
	l    *winLab
	ou   string
	cont string // CN=Deleted Objects,<head>, resolved through the WKGUID
	seq  int
}

func newRfix(t *testing.T, l *winLab, name string) *rfix {
	t.Helper()
	f := &rfix{t: t, l: l}
	f.ou = fmt.Sprintf("OU=t1736-%s-%d,%s", name, time.Now().UnixNano()%1_000_000, winDom)
	a := ldap.NewAddRequest(f.ou, nil)
	a.Attribute("objectClass", []string{"top", "organizationalUnit"})
	if err := l.admin.Add(a); err != nil {
		t.Fatalf("fixture OU: %v", err)
	}
	t.Cleanup(func() { // tree delete: the fixture's live children go to the Recycle Bin with it
		if err := l.admin.Del(ldap.NewDelRequest(f.ou, []ldap.Control{valueless(oidTreeDelete, true)})); err != nil {
			t.Errorf("cleanup %s: %v", f.ou, err)
		}
	})
	ref := &refStep7{t: t, conn: l.admin}
	cont, err := ref.deletedObjectsDN(winDom)
	if err != nil {
		t.Fatal(err)
	}
	f.cont = cont
	return f
}

func (f *rfix) name(p string) string { f.seq++; return fmt.Sprintf("%s%d", p, f.seq) }

func (f *rfix) add(dnText string, attrs map[string][]string) guid.GUID {
	f.t.Helper()
	a := ldap.NewAddRequest(dnText, nil)
	for k, v := range attrs {
		a.Attribute(k, v)
	}
	if err := f.l.admin.Add(a); err != nil {
		f.t.Fatalf("add %s: %v", dnText, err)
	}
	return f.guidOf(dnText)
}

func (f *rfix) guidOf(dnText string) guid.GUID {
	f.t.Helper()
	e := f.l.read(dnText, nil, "objectGUID")
	g, err := guid.FromBytes(e.GetRawAttributeValue("objectGUID"))
	if err != nil {
		f.t.Fatal(err)
	}
	return g
}

func (f *rfix) user(under, name string) (string, guid.GUID) {
	n := f.name(name)
	d := "CN=" + n + "," + under
	return d, f.add(d, map[string][]string{
		"objectClass": {"top", "person", "organizationalPerson", "user"}, "sAMAccountName": {n},
		"userAccountControl": {"514"}, "description": {"t1736 victim"}})
}

func (f *rfix) group(under, name string) (string, guid.GUID) {
	n := f.name(name)
	d := "CN=" + n + "," + under
	return d, f.add(d, map[string][]string{"objectClass": {"top", "group"}, "sAMAccountName": {n}, "groupType": {"-2147483646"}})
}

// modify applies one admin modification; a refusal is returned so a plant the DC will not accept
// (sIDHistory, for one) is reported, not hidden.
func (f *rfix) modify(dnText string, build func(m *ldap.ModifyRequest)) error {
	m := ldap.NewModifyRequest(dnText, nil)
	build(m)
	return f.l.admin.Modify(m)
}

// del deletes through the Recycle Bin and waits, by polling the condition, until the deleted object is
// readable by GUID to the lab Administrator.
func (f *rfix) del(dnText string, id guid.GUID) {
	f.t.Helper()
	if err := f.l.admin.Del(ldap.NewDelRequest(dnText, nil)); err != nil {
		f.t.Fatalf("delete %s: %v", dnText, err)
	}
	base := id.ObjectRef()
	deadline := time.Now().Add(30 * time.Second)
	for {
		r, err := f.l.admin.Search(ldap.NewSearchRequest(base, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false,
			"(objectClass=*)", []string{"isDeleted"}, []ldap.Control{valueless(oidShowDeleted, true)}))
		if err == nil && len(r.Entries) == 1 && entryHas(r.Entries[0], "isDeleted") {
			return
		}
		if time.Now().After(deadline) {
			f.t.Fatalf("%s is not visible as deleted after 30 s: %v", dnText, err)
		}
		time.Sleep(200 * time.Millisecond) // polling the DC for the condition, not a fixed wait
	}
}

// --- the R15 (b) grant on CN=Deleted Objects -------------------------------------------------------

func sdOwnerDACL(owner []byte, control uint16, aclRev byte, aces [][]byte, withDACL bool) []byte {
	h := make([]byte, 20)
	h[0] = 1
	ctl := control | 0x8000
	var acl []byte
	if withDACL {
		ctl |= 0x0004
		acl = []byte{aclRev, 0, 0, 0, 0, 0, 0, 0}
		for _, a := range aces {
			acl = append(acl, a...)
		}
		binary.LittleEndian.PutUint16(acl[2:], uint16(len(acl)))
		binary.LittleEndian.PutUint16(acl[4:], uint16(len(aces)))
	} else {
		ctl &^= 0x0004
	}
	binary.LittleEndian.PutUint16(h[2:], ctl)
	binary.LittleEndian.PutUint32(h[4:], 20)
	if withDACL {
		binary.LittleEndian.PutUint32(h[16:], uint32(20+len(owner)))
	}
	return append(append(h, owner...), acl...)
}

func (f *rfix) containerSD() sd.SD {
	f.t.Helper()
	r, err := f.l.admin.Search(ldap.NewSearchRequest(f.cont, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false,
		"(objectClass=*)", []string{"nTSecurityDescriptor"}, []ldap.Control{valueless(oidShowDeleted, true), restoreSDFlags(0x5, false)}))
	if err != nil || len(r.Entries) != 1 {
		f.t.Fatalf("read the container descriptor as Administrator: %v", err)
	}
	s, err := sd.Decode(sd.Raw(r.Entries[0].GetRawAttributeValue("nTSecurityDescriptor")))
	if err != nil {
		f.t.Fatal(err)
	}
	return s
}

func (f *rfix) writeContainer(flags byte, sdBytes []byte) error {
	m := ldap.NewModifyRequest(f.cont, []ldap.Control{valueless(oidShowDeleted, true), restoreSDFlags(flags, true)})
	m.Replace("nTSecurityDescriptor", []string{string(sdBytes)})
	return f.l.admin.Modify(m)
}

// putContainer sets owner SYSTEM and the given DACL on the container: take ownership (Domain Admins,
// the KB 892806 step), then one owner+DACL write (SD_FLAGS 0x5) giving the owner back to SYSTEM.
// [UNVERIFIED — LAB: Windows] that an Administrator can do both over LDAP is T-1734 item 1; a refusal
// fails the case with that name.
func (f *rfix) putContainerErr(control uint16, rev byte, aces [][]byte) error {
	da, err := sid.Parse(f.l.prefix + "-512")
	if err != nil {
		return err
	}
	system, _ := sid.Parse("S-1-5-18")
	if err := f.writeContainer(0x1, sdOwnerDACL(da.Bytes(), 0, 0, nil, false)); err != nil {
		return fmt.Errorf("take ownership of CN=Deleted Objects over LDAP (T-1734 item 1): %w", err)
	}
	if err := f.writeContainer(0x5, sdOwnerDACL(system.Bytes(), control, rev, aces, true)); err != nil {
		return fmt.Errorf("write owner SYSTEM + DACL on CN=Deleted Objects (T-1734 item 1): %w", err)
	}
	return nil
}

func (f *rfix) putContainer(control uint16, rev byte, aces [][]byte) {
	f.t.Helper()
	if err := f.putContainerErr(control, rev, aces); err != nil {
		f.t.Fatal(err)
	}
}

func aceDenyObject(sidRaw []byte, mask uint32, objType *guid.GUID) []byte {
	if objType == nil {
		a := []byte{0x01, 0}
		a = binary.LittleEndian.AppendUint16(a, uint16(8+len(sidRaw)))
		a = binary.LittleEndian.AppendUint32(a, mask)
		return append(a, sidRaw...)
	}
	size := 4 + 4 + 4 + 16 + len(sidRaw)
	a := []byte{0x06, 0}
	a = binary.LittleEndian.AppendUint16(a, uint16(size))
	a = binary.LittleEndian.AppendUint32(a, mask)
	a = binary.LittleEndian.AppendUint32(a, 1) // ACE_OBJECT_TYPE_PRESENT
	a = append(a, objType[:]...)
	return append(a, sidRaw...)
}

// assertNoGrant proves the lab starts without the connector account holding List Contents.
func (f *rfix) assertNoGrant(ref *refStep7) {
	f.t.Helper()
	if err := ref.GrantCheck(winDom); err == nil {
		f.t.Fatal("precondition: the connector account already holds List Contents on CN=Deleted Objects (dirty lab from an earlier run; make windows-lab-reset)")
	}
}

// grant gives the dedicated group one explicit non-inheritable LC|RC ACE on the container, with owner
// SYSTEM, puts the connector account in that group and registers the restore of the original container
// descriptor. It returns the group's SID. The connector's NEXT bind sees the membership.
func (f *rfix) grant() []byte {
	f.t.Helper()
	orig := f.containerSD()
	if !orig.HasOwner || orig.Owner.String() != "S-1-5-18" {
		f.t.Fatalf("precondition: the container owner is %v, not SYSTEM (dirty lab)", orig.Owner)
	}
	var origACEs [][]byte
	for _, a := range orig.DACL.ACEs {
		origACEs = append(origACEs, a.Raw)
	}
	gdn, _ := f.group(f.ou, "restore-read")
	gsid := f.l.read(gdn, nil, "objectSid").GetRawAttributeValue("objectSid")
	svcDN := f.l.read("<SID="+fmt.Sprintf("%x", f.l.svcSID)+">", nil, "distinguishedName").DN
	if err := f.modify(gdn, func(m *ldap.ModifyRequest) { m.Add("member", []string{svcDN}) }); err != nil {
		f.t.Fatalf("add the connector account to the grant group: %v", err)
	}
	// The ACE goes ahead of the first inherited ACE (canonical order: explicit before inherited).
	var next [][]byte
	placed := false
	for _, a := range orig.DACL.ACEs {
		if !placed && a.Inherited() {
			next = append(next, aceAllow(gsid, sd.MaskListContents|sd.MaskReadControl))
			placed = true
		}
		next = append(next, a.Raw)
	}
	if !placed {
		next = append(next, aceAllow(gsid, sd.MaskListContents|sd.MaskReadControl))
	}
	f.t.Cleanup(func() {
		if err := f.putContainerErr(uint16(orig.Control), orig.DACL.Revision, origACEs); err != nil {
			f.t.Errorf("RESTORE of the CN=Deleted Objects descriptor FAILED (make windows-lab-reset): %v", err)
			return
		}
		if back := f.containerSD(); len(back.DACL.ACEs) != len(orig.DACL.ACEs) || back.Owner != orig.Owner {
			f.t.Errorf("RESTORE of the CN=Deleted Objects descriptor FAILED (make windows-lab-reset): %d ACEs, owner %v", len(back.DACL.ACEs), back.Owner)
		}
	})
	f.putContainer(uint16(orig.Control), orig.DACL.Revision, next)
	return gsid
}

// denyOn prepends a deny ACE for the connector account to dnText's DACL (deny first = canonical).
func (f *rfix) denyOn(dnText string, mask uint32, objType *guid.GUID) {
	f.t.Helper()
	r, err := f.l.admin.Search(ldap.NewSearchRequest(dnText, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false,
		"(objectClass=*)", []string{"nTSecurityDescriptor"}, []ldap.Control{daclOnly()}))
	if err != nil || len(r.Entries) != 1 {
		f.t.Fatalf("read DACL of %s: %v", dnText, err)
	}
	bad, err := withDeny(r.Entries[0].GetRawAttributeValue("nTSecurityDescriptor"), aceDenyObject(f.l.svcSID, mask, objType))
	if err != nil {
		f.t.Fatal(err)
	}
	m := ldap.NewModifyRequest(dnText, []ldap.Control{daclOnly()})
	m.Replace("nTSecurityDescriptor", []string{string(bad)})
	if err := f.l.admin.Modify(m); err != nil {
		f.t.Fatalf("set deny on %s: %v", dnText, err)
	}
}

func randomGUID(t *testing.T) guid.GUID {
	t.Helper()
	var g guid.GUID
	if _, err := rand.Read(g[:]); err != nil {
		t.Fatal(err)
	}
	return g
}

func isCode(err error, code string) bool {
	s := asStep7(err)
	return s != nil && s.Code == code
}

// ---------------------------------------------------------------------------------------------------
// CC-WK-32 grant check
// ---------------------------------------------------------------------------------------------------

func TestWindowsLabCCWK32GrantCheck(t *testing.T) {
	l := newWinLab(t)
	f := newRfix(t, l, "cc32")
	vdn, vid := f.user(f.ou, "t1736-v")
	f.del(vdn, vid)

	// 1. Connection identity WITHOUT the R15 (b) ACE.
	before := newRefStep7(l, false)
	f.assertNoGrant(before)
	_, err := before.Step7(winDom, vid)
	s := asStep7(err)
	if s == nil || s.Code != "INSUFFICIENT_RIGHTS" || !strings.Contains(s.Right, "List Contents on Deleted Objects") {
		t.Fatalf("no ACE: got %v, want INSUFFICIENT_RIGHTS naming List Contents on Deleted Objects", err)
	}
	if before.targetReads != 0 {
		t.Errorf("no ACE: %d target read(s) were issued; the grant check must come first and stop", before.targetReads)
	}
	// Why the check must read the descriptor and never try the read: the DC answers the same
	// noSuchObject as for an object that never existed (T-1633).
	if _, rerr := before.ReadTarget(vid, restoreR2); !isCode(rerr, "OBJECT_NOT_FOUND") {
		t.Errorf("without List Contents the raw target read must look like 'never existed' (noSuchObject), got %v", rerr)
	}

	// 2. WITH the ACE (owner SYSTEM, one explicit non-inheritable LC|RC ACE).
	gsid := f.grant()
	ref := newRefStep7(l, false)
	if err := ref.GrantCheck(winDom); err != nil {
		t.Fatalf("with the ACE: grant check = %v, want proven", err)
	}
	cs, err := ref.ContainerSD(winDom)
	if err != nil {
		t.Fatalf("Read Control half: %v", err)
	}
	if !cs.HasOwner || cs.Owner.String() != "S-1-5-18" {
		t.Errorf("Read Control returns the container owner: got %v, want SYSTEM (S-1-5-18)", cs.Owner)
	}
	// The ACE survives the owner reset to SYSTEM: seen by the connector (RC) and by Administrator.
	for who, s := range map[string]sd.SD{"connector (RC)": cs, "Administrator": f.containerSD()} {
		found := false
		for _, a := range s.DACL.ACEs {
			if a.Type == sd.TypeAccessAllowed && bytes.Equal(a.Trustee.Bytes(), gsid) &&
				a.Mask&(sd.MaskListContents|sd.MaskReadControl) == sd.MaskListContents|sd.MaskReadControl &&
				a.Flags&(sd.FlagContainerInherit|sd.FlagObjectInherit) == 0 {
				found = true
			}
		}
		if !found {
			t.Errorf("the LC|RC ACE for the dedicated group is not in the container DACL as seen by %s", who)
		}
	}
	e, err := ref.Step7(winDom, vid)
	if err != nil {
		t.Fatalf("with the ACE: Step7 = %v, want the R2 set", err)
	}
	for _, n := range mustBePresent("user") {
		if !entryHas(e, n) {
			t.Errorf("R2 set: %s missing from the deleted user", n)
		}
	}
	if v := entryValues(e, "isDeleted"); len(v) != 1 || v[0] != "TRUE" {
		t.Errorf("isDeleted = %v, want TRUE", v)
	}

	// 3. A GUID the DC has no object for. A recycled object answers the same way (past
	// msDS-deletedObjectLifetime, default 180 days, which the lab cannot age): after the grant is
	// proven, noSuchObject is OBJECT_NOT_FOUND, never INSUFFICIENT_RIGHTS.
	_, err = ref.Step7(winDom, randomGUID(t))
	if !isCode(err, "OBJECT_NOT_FOUND") {
		t.Fatalf("unknown GUID after the grant is proven: got %v, want OBJECT_NOT_FOUND", err)
	}
}

// ---------------------------------------------------------------------------------------------------
// CC-WK-33 absent attributes
// ---------------------------------------------------------------------------------------------------

func TestWindowsLabCCWK33AbsentAttributes(t *testing.T) {
	l := newWinLab(t)
	f := newRfix(t, l, "cc33")
	f.assertNoGrant(newRefStep7(l, false))
	f.grant()
	ref := newRefStep7(l, false) // after the grant: its token holds the dedicated group

	// An untouched user: none of the optional attributes set. Each is absent AND proven readable, so
	// "not set": the target plans as not tier0.
	udn, uid := f.user(f.ou, "t1736-clean")
	f.del(udn, uid)
	e, err := ref.Step7(winDom, uid)
	if err != nil {
		t.Fatalf("untouched user: %v", err)
	}
	v, why := ref.AbsentAttributeRule(e)
	if v.Tier0 {
		t.Errorf("untouched user must plan as not tier0 (absent and proven readable = not set); got bases %v:\n  %s", v.Bases, strings.Join(why, "\n  "))
	}

	// Deny Read Property for the connection identity on each optional attribute in turn, before
	// deletion. The attribute may be set (planted where the DC allows) or not: either way the
	// descriptor no longer proves it readable, so absence must read as UNKNOWN, not "not set".
	for _, attr := range restoreOptional {
		t.Run("deny RP on "+attr, func(t *testing.T) {
			victim, vid := f.user(f.ou, "t1736-d")
			f.plant(t, victim, attr)
			ag, _, _, err := ref.schemaGUIDs(attr)
			if err != nil {
				t.Fatal(err)
			}
			f.denyOn(victim, sd.MaskReadProp, &ag)
			f.del(victim, vid)
			e, err := ref.Step7(winDom, vid)
			if err != nil {
				t.Fatalf("Step7: %v", err)
			}
			if entryHas(e, attr) {
				t.Fatalf("%s is returned although Read Property on it is denied to the connection identity", attr)
			}
			v, why := ref.AbsentAttributeRule(e)
			if !v.Tier0 || !v.has("UNKNOWN") {
				t.Errorf("deny RP on %s: got bases %v (tier0 %v), want TIER0_REFUSED basis UNKNOWN; rule saw: %v", attr, v.Bases, v.Tier0, why)
			}
		})
	}

	// Deny RP+RC on the object: the DC returns the entry with no attributes at all.
	t.Run("deny RP and RC on the object", func(t *testing.T) {
		victim, vid := f.user(f.ou, "t1736-dall")
		f.denyOn(victim, sd.MaskReadProp|sd.MaskReadControl, nil)
		f.del(victim, vid)
		e, err := ref.Step7(winDom, vid)
		if err != nil {
			t.Fatalf("Step7: %v", err)
		}
		v, why := ref.AbsentAttributeRule(e)
		if !v.Tier0 || !v.has("UNKNOWN") {
			t.Errorf("deny RP+RC: got bases %v (tier0 %v), want TIER0_REFUSED basis UNKNOWN; rule saw: %v", v.Bases, v.Tier0, why)
		}
	})
}

// plant sets attr on dnText where the DC accepts it. A DC that refuses (sIDHistory and
// msDS-SecondaryKrbTgtNumber are written by the system, not by a plain modify) is logged and the case
// goes on: the deny case checks the proof status, which does not depend on the value being present.
func (f *rfix) plant(t *testing.T, dnText, attr string) {
	t.Helper()
	var err error
	switch attr {
	case "adminCount":
		err = f.modify(dnText, func(m *ldap.ModifyRequest) { m.Replace(attr, []string{"1"}) })
	case "msDS-AllowedToDelegateTo":
		err = f.modify(dnText, func(m *ldap.ModifyRequest) { m.Add(attr, []string{"cifs/t1736." + winFQDN}) })
	case "msDS-AllowedToActOnBehalfOfOtherIdentity":
		err = f.modify(dnText, func(m *ldap.ModifyRequest) {
			m.Replace(attr, []string{string(lSDWithDACL(aceAllow(f.l.svcSID, 0xF01FF)))})
		})
	case "isCriticalSystemObject":
		err = f.modify(dnText, func(m *ldap.ModifyRequest) { m.Replace(attr, []string{"TRUE"}) })
	case "memberOf":
		gdn, _ := f.group(f.ou, "t1736-g")
		err = f.modify(gdn, func(m *ldap.ModifyRequest) { m.Add("member", []string{dnText}) })
	case "sIDHistory":
		err = f.modify(dnText, func(m *ldap.ModifyRequest) { m.Add(attr, []string{string(f.l.svcSID)}) })
	default:
		err = fmt.Errorf("no plant recipe for %s", attr)
	}
	if err != nil {
		t.Logf("NOT PLANTED %s on %s: %v (deny case judged on proof status only)", attr, dnText, err)
	}
}

// ---------------------------------------------------------------------------------------------------
// CC-WK-34 C2 from both sides
// ---------------------------------------------------------------------------------------------------

// ccwk34First is the first CC-WK-34 case: a user in a tier0 group, deleted; the target read carries
// control 2065. The expected outcome is TIER0_REFUSED basis C2 coming from the target's own memberOf.
// It returns an error instead of failing so the same body is the real case and the mutation witness.
func ccwk34First(ref *refStep7, vid guid.GUID, groups map[guid.GUID]string) error {
	e, err := ref.Step7(winDom, vid)
	if err != nil {
		return fmt.Errorf("Step7: %w", err)
	}
	v := ref.C2(e, vid, groups)
	if !v.Tier0 || !v.has("C2") {
		return fmt.Errorf("want TIER0_REFUSED basis C2, got tier0=%v bases=%v", v.Tier0, v.Bases)
	}
	if v.Source["C2"] != "memberOf" {
		return fmt.Errorf("C2 must come from the target's memberOf (read with 2065); it came from %q", v.Source["C2"])
	}
	return nil
}

type c2Fixture struct {
	f      *rfix
	groups map[guid.GUID]string
	user   guid.GUID
}

// c2User builds the tier0 group (designated, standing in for a C1/C13/designated group of the
// connector's set), a user in it and deletes the user.
func (f *rfix) c2User(grp string, gdn string, denyMemberOf bool, ref *refStep7) guid.GUID {
	f.t.Helper()
	udn, uid := f.user(f.ou, "t1736-c2")
	if err := f.modify(gdn, func(m *ldap.ModifyRequest) { m.Add("member", []string{udn}) }); err != nil {
		f.t.Fatalf("add %s to %s: %v", udn, grp, err)
	}
	if denyMemberOf {
		ag, _, _, err := ref.schemaGUIDs("memberOf")
		if err != nil {
			f.t.Fatal(err)
		}
		f.denyOn(udn, sd.MaskReadProp, &ag)
	}
	f.del(udn, uid)
	return uid
}

func TestWindowsLabCCWK34C2BothSides(t *testing.T) {
	l := newWinLab(t)
	f := newRfix(t, l, "cc34")
	f.assertNoGrant(newRefStep7(l, false))
	f.grant()
	ref := newRefStep7(l, false)
	gdn, gid := f.group(f.ou, "t1736-tier0grp")
	groups := map[guid.GUID]string{gid: gdn}

	// Case 1: Plan with control 2065 on the target read -> C2 from memberOf.
	first := f.c2User("tier0grp", gdn, false, ref)
	if err := ccwk34First(ref, first, groups); err != nil {
		t.Errorf("case 1 (2065 on the target read): %v", err)
	}
	// Case 2: the target's memberOf denied before deletion -> C2 from the group-side member cross-check.
	second := f.c2User("tier0grp", gdn, true, ref)
	e, err := ref.Step7(winDom, second)
	if err != nil {
		t.Fatal(err)
	}
	if entryHas(e, "memberOf") {
		t.Fatal("memberOf is returned although Read Property on it is denied; the case does not test the cross-check")
	}
	v := ref.C2(e, second, groups)
	if !v.Tier0 || !v.has("C2") || v.Source["C2"] != "member" {
		t.Errorf("case 2 (memberOf denied): want TIER0_REFUSED basis C2 from the group-side member read, got tier0=%v bases=%v source=%v", v.Tier0, v.Bases, v.Source)
	}
}

// The mutation witness required by CC-WK-34: a build that drops control 2065 from the target read must
// fail the first case. Run here as a test of the case itself: with 2065 dropped the target's memberOf
// comes back empty (the DC's behaviour, T-1633) and ccwk34First must report the defect. If this test
// fails, the case no longer proves the control is sent.
func TestWindowsLabCCWK34DroppingControl2065IsCaught(t *testing.T) {
	l := newWinLab(t)
	f := newRfix(t, l, "cc34m")
	f.assertNoGrant(newRefStep7(l, false))
	f.grant()
	good, mutant := newRefStep7(l, false), newRefStep7(l, true)
	gdn, gid := f.group(f.ou, "t1736-tier0grp")
	groups := map[guid.GUID]string{gid: gdn}
	vid := f.c2User("tier0grp", gdn, false, good)

	if err := ccwk34First(good, vid, groups); err != nil {
		t.Fatalf("with 2065 the first case must pass: %v", err)
	}
	e, err := mutant.Step7(winDom, vid)
	if err != nil {
		t.Fatal(err)
	}
	if entryHas(e, "memberOf") {
		t.Fatal("without 2065 a deleted object's memberOf must be empty on Windows (T-1633); it was returned, so the witness proves nothing")
	}
	if err := ccwk34First(mutant, vid, groups); err == nil {
		t.Fatal("a target read without control 2065 passed the first CC-WK-34 case: the case does not prove the control is sent")
	}
}

// ---------------------------------------------------------------------------------------------------
// CC-WK-35 classes and retention
// ---------------------------------------------------------------------------------------------------

func TestWindowsLabCCWK35ClassesAndRetention(t *testing.T) {
	l := newWinLab(t)
	f := newRfix(t, l, "cc35")
	f.assertNoGrant(newRefStep7(l, false))
	f.grant()
	ref := newRefStep7(l, false)

	// The must-be-present set holds for each class (a missing one refuses), and nothing the contract
	// does not require is demanded: each class plans as not tier0 when all of its set is present.
	// Measured for a deleted user only so far; a wrong entry here refuses, the safe direction, and this
	// case is where it is corrected.
	classes := []struct {
		name  string
		class string
		make  func() (string, guid.GUID)
	}{
		{"group", "group", func() (string, guid.GUID) { return f.group(f.ou, "t1736-grp") }},
		{"computer", "computer", func() (string, guid.GUID) {
			n := f.name("t1736-pc")
			d := "CN=" + n + "," + f.ou
			return d, f.add(d, map[string][]string{"objectClass": {"top", "person", "organizationalPerson", "user", "computer"},
				"sAMAccountName": {n + "$"}, "userAccountControl": {"4098"}})
		}},
		{"contact", "contact", func() (string, guid.GUID) {
			d := "CN=" + f.name("t1736-ct") + "," + f.ou
			return d, f.add(d, map[string][]string{"objectClass": {"top", "person", "organizationalPerson", "contact"}})
		}},
		{"organizationalUnit", "organizationalUnit", func() (string, guid.GUID) {
			d := "OU=" + f.name("t1736-ou") + "," + f.ou
			return d, f.add(d, map[string][]string{"objectClass": {"top", "organizationalUnit"}})
		}},
	}
	for _, c := range classes {
		t.Run("class "+c.name, func(t *testing.T) {
			dnText, id := c.make()
			f.del(dnText, id)
			e, err := ref.Step7(winDom, id)
			if err != nil {
				t.Fatalf("Step7: %v", err)
			}
			if got := restoreClass(e); got != c.class {
				t.Fatalf("class = %q, want %q (objectClass %v)", got, c.class, entryValues(e, "objectClass"))
			}
			v, why := ref.AbsentAttributeRule(e)
			if v.Tier0 {
				t.Errorf("a deleted %s with all of its must-be-present set plans as tier0 basis %v:\n  %s\n  returned attributes: %v",
					c.name, v.Bases, strings.Join(why, "\n  "), attrNames(e))
			}
		})
	}

	// Each optional value is retained and read.
	t.Run("optional values retained and read", func(t *testing.T) {
		udn, uid := f.user(f.ou, "t1736-opt")
		planted := map[string]bool{}
		for _, a := range []string{"sIDHistory", "msDS-AllowedToActOnBehalfOfOtherIdentity", "isCriticalSystemObject"} {
			f.plant(t, udn, a)
			planted[a] = entryHas(f.l.read(udn, nil, a), a)
		}
		f.del(udn, uid)
		e, err := ref.Step7(winDom, uid)
		if err != nil {
			t.Fatal(err)
		}
		exercised := 0
		for a, ok := range planted {
			switch {
			case !ok:
				t.Logf("NOT PROVEN %s: the DC refused the plant, so retention was not exercised (needs the T-1734 recipe)", a)
			case !entryHas(e, a):
				exercised++
				t.Errorf("%s was set before deletion and is not returned for the deleted user: the classifier would read it as unreadable", a)
			default:
				exercised++
			}
		}
		if exercised == 0 {
			t.Skipf("NOT PROVEN: the DC refused every plant, so no optional-value retention was exercised (needs the T-1734 recipe); this is not a pass")
		}
	})

	// An inheritable deny set on the OU before a child's deletion still applies to the deleted child:
	// the deleted child is no more readable than it was live. A failure triggers TM-D33 rule 7.
	t.Run("inherited deny still applies to the deleted child", func(t *testing.T) {
		ouDN := "OU=" + f.name("t1736-inh") + "," + f.ou
		f.add(ouDN, map[string][]string{"objectClass": {"top", "organizationalUnit"}})
		desc, _, _, err := ref.schemaGUIDs("description")
		if err != nil {
			t.Fatal(err)
		}
		// Object-specific, inheritable (CI|OI = 0x03) deny of Read Property on `description`.
		ace := aceDenyObject(f.l.svcSID, sd.MaskReadProp, &desc)
		ace[1] = 0x03
		r := f.l.read(ouDN, daclOnly(), "nTSecurityDescriptor")
		raw := r.GetRawAttributeValue("nTSecurityDescriptor")
		withInh, err := withDeny(raw, ace)
		if err != nil {
			t.Fatal(err)
		}
		m := ldap.NewModifyRequest(ouDN, []ldap.Control{daclOnly()})
		m.Replace("nTSecurityDescriptor", []string{string(withInh)})
		if err := f.l.admin.Modify(m); err != nil {
			t.Fatalf("set the inheritable deny on %s: %v", ouDN, err)
		}
		cdn, cid := f.user(ouDN, "t1736-child")
		live, err := f.l.dialSvc().Search(ldap.NewSearchRequest(cdn, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false,
			"(objectClass=*)", []string{"description"}, nil))
		if err != nil || len(live.Entries) != 1 {
			t.Fatalf("live read of the child as the connector: %v", err)
		}
		if entryHas(live.Entries[0], "description") {
			t.Fatal("the inherited deny does not hide `description` on the live child; the case would prove nothing")
		}
		f.del(cdn, cid)
		e, err := ref.ReadTarget(cid, []string{"description", "objectGUID", "isDeleted"})
		if err != nil {
			t.Fatal(err)
		}
		if entryHas(e, "description") {
			t.Error("TM-D33 rule 7: the deleted child returns `description`, which the live child hid from the connection identity. Disable kind 6 (rule 7) and file a security bug")
		}
	})

	// A confidential attribute (LAPS) on a deleted computer still needs its live right.
	t.Run("LAPS password is not returned without its live right", func(t *testing.T) {
		n := f.name("t1736-laps")
		pdn := "CN=" + n + "," + f.ou
		pid := f.add(pdn, map[string][]string{"objectClass": {"top", "person", "organizationalPerson", "user", "computer"},
			"sAMAccountName": {n + "$"}, "userAccountControl": {"4098"}})
		const laps = "msLAPS-Password"
		if err := f.modify(pdn, func(m *ldap.ModifyRequest) {
			m.Replace(laps, []string{`{"n":"Administrator","t":"1dc0000000000000","p":"t1736-canary"}`})
		}); err != nil {
			t.Fatalf("NOT PROVEN: the DC refused to set %s on a computer (%v); the case needs a plant recipe from T-1734", laps, err)
		}
		liveRead, err := f.l.dialSvc().Search(ldap.NewSearchRequest(pdn, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false,
			"(objectClass=*)", []string{laps}, nil))
		if err != nil || len(liveRead.Entries) != 1 || entryHas(liveRead.Entries[0], laps) {
			t.Fatalf("live: the connector account must not read %s (err %v); the case would prove nothing", laps, err)
		}
		f.del(pdn, pid)
		adm, err := f.l.admin.Search(ldap.NewSearchRequest(pid.ObjectRef(), ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false,
			"(objectClass=*)", []string{laps}, []ldap.Control{valueless(oidShowDeleted, true)}))
		if err != nil || len(adm.Entries) != 1 {
			t.Fatalf("Administrator read of the deleted computer: %v", err)
		}
		t.Logf("OBSERVED %s retained on the deleted computer and visible to Administrator: %v", laps, entryHas(adm.Entries[0], laps))
		e, err := ref.ReadTarget(pid, []string{laps, "objectGUID", "isDeleted"})
		if err != nil {
			t.Fatal(err)
		}
		if entryHas(e, laps) {
			t.Error("TM-D33 rule 7: the deleted computer returns " + laps + " to the connection identity, which lacks Control Access on it. Disable kind 6 (rule 7) and file a security bug")
		}
	})
}

func attrNames(e *ldap.Entry) []string {
	var n []string
	for _, a := range e.Attributes {
		n = append(n, a.Name)
	}
	return n
}
