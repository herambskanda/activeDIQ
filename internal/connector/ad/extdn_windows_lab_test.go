//go:build lab && windowslab

// Windows-lab verification of the extended-DN control on link values (T-1331, follow-up of T-1202, which
// proved DnValue.guid/sid on Samba only). Four questions Samba cannot answer:
//
//  1. member;range=0-1499 and the follow-up ;range=1500-* with the extended-DN control (valueless) return
//     <GUID=..>;<SID=..>;dn on every value, head and chunk alike;
//  2. whether the entry's own name is extended too (Samba does; Entry.DN stays plain either way);
//  3. a foreign-domain member (FSP) and a Recycle-Bin-deleted member: which of GUID/SID the DC supplies;
//  4. the <GUID=hex> octets equal objectGUID's octets, so DnValue.guid is the RFC-order GUID.
//
// Assertions pin what the spec requires; observations the DC decides (3, and 2) are printed as
// `RESULT …` lines for knowledge/development/domain/ and asserted only for consistency (the connector
// passes on exactly what the DC supplied, derives nothing). Run under with-dc1-lock:
//
//	lab/windows/bin/with-dc1-lock -- go test -count=1 -tags 'lab windowslab' -run TestWindowsLabExtendedDN -v ./internal/connector/ad/
package ad

import (
	"context"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/skenzeriq/activediq/internal/directory/attr/guid"
	"github.com/skenzeriq/activediq/internal/directory/attr/sid"
	"github.com/skenzeriq/activediq/internal/directory/dn"
)

const (
	extdnMembers = 1600 // above the 1500 MaxValRange window, so the read needs a follow-up chunk
	extdnWindow  = 1500
)

// rawExtDN is the extended-DN control sent without a value, built here (not through the product) so the
// DC's answer is observed independently of the code under test.
func rawExtDN() ldap.Control { return ldap.NewControlString("1.2.840.113556.1.4.529", false, "") }

// rawMembers reads member through admin with the given attribute spelling (e.g. "member;range=0-1499")
// and returns the entry name and the values of the first attribute returned for that base name.
func (l *sdvLab) rawMembers(t *testing.T, groupDN, attrSpelling string) (entryName, attrName string, vals []string) {
	t.Helper()
	r, err := l.admin.Search(ldap.NewSearchRequest(groupDN, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false,
		"(objectClass=*)", []string{attrSpelling}, []ldap.Control{rawExtDN()}))
	if err != nil || len(r.Entries) != 1 {
		t.Fatalf("raw read %s %s: %v", groupDN, attrSpelling, err)
	}
	e := r.Entries[0]
	for _, a := range e.Attributes {
		if strings.HasPrefix(strings.ToLower(a.Name), "member") {
			return e.DN, a.Name, a.Values
		}
	}
	return e.DN, "", nil
}

func extdnGroup(t *testing.T, l *sdvLab, suffix string) (ou, grp string) {
	t.Helper()
	ou = "OU=t1331" + suffix + "," + sdvManaged
	l.ou(t, ou)
	grp = "CN=grp," + ou
	l.add(t, grp, l.admin, []string{"top", "group"}, map[string][]string{"sAMAccountName": {"t1331g" + suffix}, "groupType": {"-2147483646"}})
	return ou, grp
}

func TestWindowsLabExtendedDNWithRangedMember(t *testing.T) {
	l := sdvDial(t)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano()%1e9)
	ou, grp := extdnGroup(t, l, suffix)

	// 1600 users, deterministic names; the first carries characters that need DN escaping.
	want := map[string]guid.GUID{} // lower-case DN -> objectGUID
	wantSID := map[string]sid.SID{}
	var members []string
	for i := 0; i < extdnMembers; i++ {
		cn := fmt.Sprintf("u%04d", i)
		if i == 0 {
			cn = `Müller\, A+#"x`
		}
		d := "CN=" + extdnEscRDN(cn) + "," + ou
		a := ldap.NewAddRequest(d, nil)
		a.Attribute("objectClass", []string{"top", "person", "organizationalPerson", "user"})
		a.Attribute("sAMAccountName", []string{fmt.Sprintf("t1331%s_%04d", suffix, i)})
		if err := l.admin.Add(a); err != nil {
			t.Fatalf("create %s: %v", d, err)
		}
		members = append(members, d)
	}
	t.Cleanup(func() {
		for _, d := range members {
			_ = l.admin.Del(ldap.NewDelRequest(d, nil))
		}
	})
	for lo := 0; lo < len(members); lo += 200 {
		m := ldap.NewModifyRequest(grp, nil)
		m.Add("member", members[lo:min(lo+200, len(members))])
		if err := l.admin.Modify(m); err != nil {
			t.Fatalf("add members %d..: %v", lo, err)
		}
	}
	for _, d := range members {
		want[extdnKey(d)] = l.objectGUID(t, d)
		wantSID[extdnKey(d)] = l.objectSID(t, d)
	}

	// (1)+(4) raw: head and follow-up chunk, every value extended; hex octets == objectGUID octets.
	_, headName, head := l.rawMembers(t, grp, fmt.Sprintf("member;range=0-%d", extdnWindow-1))
	_, tailName, tail := l.rawMembers(t, grp, fmt.Sprintf("member;range=%d-*", extdnWindow))
	t.Logf("RESULT raw head attr=%q values=%d; follow-up attr=%q values=%d", headName, len(head), tailName, len(tail))
	if len(head) != extdnWindow || len(tail) != extdnMembers-extdnWindow {
		t.Fatalf("raw chunking: head %d (want %d), tail %d (want %d)", len(head), extdnWindow, len(tail), extdnMembers-extdnWindow)
	}
	if len(head) > 0 {
		t.Logf("RESULT raw head[0] form: %.120q", head[0])
		t.Logf("RESULT raw tail[0] form: %.120q", tail[0])
	}
	for what, vs := range map[string][]string{"head": head, "tail": tail} {
		for _, v := range vs {
			lv, err := dn.ParseLinkValue(v)
			if err != nil || !lv.HasGUID || !lv.HasSID {
				t.Fatalf("raw %s value without GUID+SID: %.120q (%v)", what, v, err)
			}
			g, ok := want[extdnKey(lv.DN)]
			if !ok {
				t.Fatalf("raw %s: unexpected member %q", what, lv.DN)
			}
			// (4): the hex in <GUID=…> is the objectGUID octet string, not a re-ordered form.
			hx := v[strings.Index(v, "<GUID=")+6:]
			hx = hx[:strings.IndexByte(hx, '>')]
			raw, err := hex.DecodeString(hx)
			if err != nil || string(raw) != string(g.Bytes()) {
				t.Fatalf("raw %s %q: <GUID=%s> octets differ from objectGUID %x", what, lv.DN, hx, g.Bytes())
			}
		}
	}

	// (2) the entry's own name.
	entryName, _, _ := l.rawMembers(t, grp, "cn")
	t.Logf("RESULT entry name with the control: extended=%v (%.100q)", strings.HasPrefix(entryName, "<"), entryName)

	// Through the connector: every value in head and chunks carries guid (== objectGUID) and sid.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	s := winSession(t)
	ref := dn.DNRef(extdnDN(t, grp))
	e, err := s.Read(ctx, ref, []string{"member"}, ReadOptions{ExtendedDN: true, MaxValues: extdnMembers + 100})
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if strings.HasPrefix(e.DN, "<") {
		t.Errorf("Entry.DN must be plain, got %.100q", e.DN)
	}
	got := e.Strings("member")
	if len(got) != extdnMembers {
		t.Fatalf("connector returned %d members, want %d (truncated=%v)", len(got), extdnMembers, e.Truncated)
	}
	seen := map[string]bool{}
	for _, v := range got {
		lv, err := dn.ParseLinkValue(v)
		if err != nil || !lv.HasGUID || !lv.HasSID {
			t.Fatalf("connector value without GUID+SID: %.120q (%v)", v, err)
		}
		k := extdnKey(lv.DN)
		if lv.GUID != want[k] {
			t.Errorf("%s: guid %s, want %s", lv.DN, lv.GUID, want[k])
		}
		if lv.SID.String() != wantSID[k].String() {
			t.Errorf("%s: sid %s, want %s", lv.DN, lv.SID, wantSID[k])
		}
		seen[k] = true
	}
	if len(seen) != extdnMembers {
		t.Errorf("%d distinct members, want %d", len(seen), extdnMembers)
	}
}

func extdnDN(t *testing.T, s string) dn.DN {
	t.Helper()
	d, err := dn.Parse(s, dn.Strict)
	if err != nil {
		t.Fatalf("dn %q: %v", s, err)
	}
	return d
}

// A foreign-domain member (FSP) and a Recycle-Bin-deleted member. The DC decides what it supplies; the
// connector must pass on exactly that: guid/sid set iff the raw extended value has them, equal to it.
func TestWindowsLabExtendedDNForeignAndRecycledMembers(t *testing.T) {
	l := sdvDial(t)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano()%1e9)
	ou, grp := extdnGroup(t, l, suffix)

	live := "CN=live," + ou
	l.user(t, live, "t1331l"+suffix, l.admin)
	gone := "CN=gone," + ou
	l.user(t, gone, "t1331d"+suffix, l.admin)

	// Foreign principals. A well-known SID always resolves to an FSP; an unresolvable domain SID is
	// tried too, and what the DC does with it is recorded (it may refuse the add).
	const wellKnown = "S-1-5-11" // NT AUTHORITY\Authenticated Users; dc1 refuses well-known SIDs (observed WILL_NOT_PERFORM)
	const foreign = "S-1-5-21-111111111-222222222-333333333-1999"
	m := ldap.NewModifyRequest(grp, nil)
	m.Add("member", []string{live, gone})
	if err := l.admin.Modify(m); err != nil {
		t.Fatal(err)
	}
	// dc1 refuses <SID=> adds (no trust), so also try the default FSP object the domain already holds.
	fspDN := "CN=" + wellKnown + ",CN=ForeignSecurityPrincipals," + winBase
	for _, s := range []string{wellKnown, foreign, fspDN} {
		fm := ldap.NewModifyRequest(grp, nil)
		if strings.HasPrefix(s, "CN=") {
			fm.Add("member", []string{s})
		} else {
			fm.Add("member", []string{"<SID=" + s + ">"})
		}
		err := l.admin.Modify(fm)
		t.Logf("RESULT add member <SID=%s>: err=%v", s, err)
	}

	// Recycle: delete a member (Recycle Bin is on in this lab). Wait for the link to leave the live group.
	if err := l.admin.Del(ldap.NewDelRequest(gone, nil)); err != nil {
		t.Fatalf("delete member: %v", err)
	}

	_, _, rawVals := l.rawMembers(t, grp, "member")
	t.Logf("RESULT members after recycle (raw, extended): %d", len(rawVals))
	rawBy := map[string]dn.LinkValue{}
	for _, v := range rawVals {
		lv, err := dn.ParseLinkValue(v)
		if err != nil {
			t.Fatalf("raw value %.120q: %v", v, err)
		}
		t.Logf("RESULT observed form: dn=%.80q guid=%v sid=%v", lv.DN, lv.HasGUID, lv.HasSID)
		rawBy[extdnKey(lv.DN)] = lv
	}
	for k, lv := range rawBy {
		if strings.Contains(k, "cn=gone,") {
			t.Logf("RESULT recycled member still listed: guid=%v sid=%v dn=%.100q", lv.HasGUID, lv.HasSID, lv.DN)
		}
	}

	s := winSession(t)
	e, err := s.Read(context.Background(), dn.DNRef(extdnDN(t, grp)), []string{"member"}, ReadOptions{ExtendedDN: true})
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	got := e.Strings("member")
	if len(got) != len(rawVals) {
		t.Fatalf("connector %d members, DC %d", len(got), len(rawVals))
	}
	for _, v := range got {
		lv, err := dn.ParseLinkValue(v)
		if err != nil {
			t.Fatalf("connector value %.120q: %v", v, err)
		}
		r, ok := rawBy[extdnKey(lv.DN)]
		if !ok {
			t.Errorf("connector member %q not in the DC's answer", lv.DN)
			continue
		}
		if lv.HasGUID != r.HasGUID || lv.HasSID != r.HasSID || (lv.HasGUID && lv.GUID != r.GUID) || (lv.HasSID && lv.SID.String() != r.SID.String()) {
			t.Errorf("%q: connector guid=%v sid=%v, DC guid=%v sid=%v (the connector must pass on exactly what the DC supplies)", lv.DN, lv.HasGUID, lv.HasSID, r.HasGUID, r.HasSID)
		}
		if strings.Contains(extdnKey(lv.DN), "foreignsecurityprincipals") {
			if !lv.HasSID {
				t.Errorf("FSP member %q carries no SID", lv.DN)
			}
		}
	}
}

// extdnEscRDN escapes an RDN value per RFC 4514 (the lab builds DNs only for its own fixtures).
func extdnEscRDN(v string) string {
	var b strings.Builder
	for i, r := range v {
		switch {
		case strings.ContainsRune(`\,+"<>;=`, r), i == 0 && (r == '#' || r == ' '):
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// extdnKey is a comparison key for a DN: the DC escapes '#' anywhere, a fixture may not.
func extdnKey(d string) string {
	return strings.ToLower(strings.ReplaceAll(d, `\#`, "#"))
}
