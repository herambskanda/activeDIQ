//go:build lab && windowslab

package read_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/skenzeriq/activediq/internal/connector/ad"
	"github.com/skenzeriq/activediq/internal/connector/read"
	"github.com/skenzeriq/activediq/internal/connector/write"
	"github.com/skenzeriq/activediq/internal/directory/attr/guid"
	"github.com/skenzeriq/activediq/internal/platform/secret"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// T-0446: the Read RPC (read.Handler over read.NewADSource, on a bufconn gRPC server) against the
// real Windows Server 2025 DC dc1 (Proxmox VM 119): the pin, a ranged `member` read at the DC's
// real MaxValRange, and the Tier-0 verdict. T-0433's Samba run cannot show these: Samba returns
// every value unranged. Run (dc1 is shared, hold the lock):
//
//	WIN_LAB_ENV=<main>/lab/windows/.win-lab.env WIN_LAB_CA=<main>/lab/windows/.win-lab-ca.pem \
//	WIN_LAB_DC_ADDR=<dc1 ip> lab/windows/bin/with-dc1-lock -- \
//	  go test -count=1 -v -timeout 30m -tags 'lab windowslab' ./internal/connector/read -run TestWindowsLabRead
//
// It plants contacts, three groups and a user in a throwaway OU and deletes the OU in t.Cleanup.
// Nothing is skipped when the lab is missing: the run fails loudly.

const (
	winDom      = "DC=win,DC=activediq,DC=test"
	winBind     = "svc-activediq@win.activediq.test"
	winAdmin    = "Administrator@win.activediq.test"
	maxValRange = 1500 // Windows default; asserted against the DC's own query policy below
	bigMembers  = 3100 // 1500 + 1500 + 100: two full windows and a short terminal one
)

func winFile(p, def string) string {
	if p != "" {
		return p
	}
	return filepath.Join("..", "..", "..", "lab", "windows", def)
}

func winEnv(t *testing.T) map[string]string {
	t.Helper()
	f, err := os.Open(winFile(os.Getenv("WIN_LAB_ENV"), ".win-lab.env"))
	if err != nil {
		t.Fatalf("windows lab not up or credentials missing (runbook windows-lab.md §10): %v", err)
	}
	defer f.Close()
	env := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if k, v, ok := strings.Cut(strings.TrimSpace(sc.Text()), "="); ok && !strings.HasPrefix(k, "#") {
			env[k] = strings.Trim(v, `"'`)
		}
	}
	return env
}

type winRead struct {
	adm   *ldap.Conn
	ident *connectorv1.DirectoryIdentity
	cli   connectorv1.ConnectorClient
	dc    *connectorv1.DcIdentity
	ou    string
}

func newWinRead(t *testing.T) *winRead {
	t.Helper()
	env := winEnv(t)
	pem, err := os.ReadFile(winFile(os.Getenv("WIN_LAB_CA"), ".win-lab-ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		t.Fatal("bad windows lab CA")
	}
	host := os.Getenv("WIN_LAB_DC_ADDR")
	if host == "" {
		host = "192.168.77.10"
	}
	tlsName := os.Getenv("WIN_LAB_TLS_NAME")
	if tlsName == "" {
		tlsName = "dc1.win.activediq.test"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	sess, err := ad.Open(ctx, ad.Config{Servers: []string{host + ":636"}, ServerName: tlsName, RootCAs: pool, PageSize: 500,
		Credential: ad.Credential{BindName: winBind, Password: secret.FromBytes([]byte(env["WIN_LAB_SVC_PASSWORD"]))}})
	if err != nil {
		t.Fatalf("connector session: %v", err)
	}
	t.Cleanup(func() { sess.Close() })
	adm, err := ldap.DialURL("ldaps://"+host+":636", ldap.DialWithTLSConfig(&tls.Config{RootCAs: pool, ServerName: tlsName, MinVersion: tls.VersionTLS12}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { adm.Close() })
	adm.SetTimeout(2 * time.Minute)
	if err := adm.Bind(winAdmin, env["WIN_LAB_ADMIN_PASSWORD"]); err != nil {
		t.Fatalf("admin bind: %v", err)
	}
	w := &winRead{adm: adm}
	w.ident = &connectorv1.DirectoryIdentity{Identity: &connectorv1.DirectoryIdentity_AdForest{AdForest: &connectorv1.AdForestIdentity{
		ForestRootNcGuid: w.guid(t, winDom)}}}
	prov := write.NewADProvider(sess, nil, w.ident, &memPins{})
	src, err := read.NewADSource(sess, prov)
	if err != nil {
		t.Fatal(err)
	}
	if w.dc, err = prov.BoundDC(ctx); err != nil {
		t.Fatal(err)
	}
	w.cli = start(t, src)
	return w
}

func (w *winRead) guid(t *testing.T, dn string) *connectorv1.Guid {
	t.Helper()
	r, err := w.adm.Search(ldap.NewSearchRequest(dn, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", []string{"objectGUID"}, nil))
	if err != nil || len(r.Entries) != 1 {
		t.Fatalf("guid of %s: %v", dn, err)
	}
	g, err := guid.FromBytes(r.Entries[0].GetRawAttributeValue("objectGUID"))
	if err != nil {
		t.Fatal(err)
	}
	return write.GUIDToWire(g)
}

func (w *winRead) add(t *testing.T, dn string, attrs map[string][]string) {
	t.Helper()
	a := ldap.NewAddRequest(dn, nil)
	for k, v := range attrs {
		a.Attribute(k, v)
	}
	if err := w.adm.Add(a); err != nil {
		t.Fatalf("add %s: %v", dn, err)
	}
}

// delTree removes dn and everything below it, deepest first (cleanup only, failures ignored).
func (w *winRead) delTree(dn string) {
	r, err := w.adm.SearchWithPaging(ldap.NewSearchRequest(dn, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", []string{"1.1"}, nil), 500)
	if err != nil {
		return
	}
	dns := make([]string, 0, len(r.Entries))
	for _, e := range r.Entries {
		dns = append(dns, e.DN)
	}
	sort.Slice(dns, func(i, j int) bool { return len(dns[i]) > len(dns[j]) })
	for _, d := range dns {
		_ = w.adm.Del(ldap.NewDelRequest(d, nil))
	}
}

// read runs the RPC and returns the header plus every chunk, in stream order, and the Completed message.
func (w *winRead) read(id, pin *connectorv1.Guid, tier0 bool, attrs ...string) (*connectorv1.ReadHeader, []*connectorv1.ValueChunk, *connectorv1.ReadCompleted, error) {
	r := &connectorv1.ReadRequest{Connection: &connectorv1.ConnectionRef{ConnectionId: "c1", DirectoryIdentity: w.ident},
		Guid: id, Attributes: attrs, IncludeTier0: tier0}
	if pin != nil {
		r.Dc = &connectorv1.DcSelection{PinnedDsaGuid: pin}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	st, err := w.cli.Read(ctx, r)
	if err != nil {
		return nil, nil, nil, err
	}
	var hd *connectorv1.ReadHeader
	var chunks []*connectorv1.ValueChunk
	var done *connectorv1.ReadCompleted
	for {
		m, err := st.Recv()
		if err != nil {
			if done != nil && errors.Is(err, io.EOF) {
				return hd, chunks, done, nil
			}
			return hd, chunks, done, err
		}
		switch e := m.GetEvent().(type) {
		case *connectorv1.ReadResponse_Header:
			hd = e.Header
		case *connectorv1.ReadResponse_Chunk:
			chunks = append(chunks, e.Chunk)
		case *connectorv1.ReadResponse_Completed:
			done = e.Completed
		}
	}
}

func attrOf(hd *connectorv1.ReadHeader, name string) *connectorv1.Attribute {
	for _, a := range hd.GetEntry().GetAttributes() {
		if strings.EqualFold(a.GetName(), name) {
			return a
		}
	}
	return nil
}

// memberDNs flattens the header attribute and its chunks, checking the ranges are contiguous.
func memberDNs(t *testing.T, hd *connectorv1.ReadHeader, chunks []*connectorv1.ValueChunk) []string {
	t.Helper()
	at := attrOf(hd, "member")
	if at == nil {
		t.Fatal("no member attribute in the header")
	}
	var out []string
	for _, v := range at.GetValues() {
		out = append(out, v.GetDn().GetDisplayDn())
	}
	next := uint32(len(out))
	if !at.GetComplete() && (at.GetRange().GetStart() != 0 || at.GetRange().GetEnd() != next-1) {
		t.Fatalf("header range %v for %d values", at.GetRange(), next)
	}
	for i, c := range chunks {
		if c.GetAttribute() != "member" || c.GetRange().GetStart() != next || c.GetRange().GetEnd() != next+uint32(len(c.GetValues()))-1 {
			t.Fatalf("chunk %d breaks the range sequence at %d: %v", i, next, c.GetRange())
		}
		if c.GetRange().GetTerminal() != (i == len(chunks)-1) {
			t.Fatalf("chunk %d terminal = %v", i, c.GetRange().GetTerminal())
		}
		for _, v := range c.GetValues() {
			out = append(out, v.GetDn().GetDisplayDn())
		}
		next += uint32(len(c.GetValues()))
	}
	return out
}

func TestWindowsLabReadPinRangedMemberAndTier0(t *testing.T) {
	w := newWinRead(t)

	// The DC's own MaxValRange, so the 1500 in the connector is shown to be the DC's value, not ours.
	qp, err := w.adm.Search(ldap.NewSearchRequest("CN=Default Query Policy,CN=Query-Policies,CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration,"+winDom,
		ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", []string{"lDAPAdminLimits"}, nil))
	if err != nil || len(qp.Entries) != 1 {
		t.Fatalf("query policy: %v", err)
	}
	dcMax := -1
	for _, v := range qp.Entries[0].GetAttributeValues("lDAPAdminLimits") {
		if k, n, ok := strings.Cut(v, "="); ok && strings.EqualFold(k, "MaxValRange") {
			dcMax, _ = strconv.Atoi(n)
		}
	}
	t.Logf("EVIDENCE dc1 MaxValRange (lDAPAdminLimits) = %d", dcMax)
	if dcMax != maxValRange {
		t.Fatalf("dc1 MaxValRange = %d, the handler assumes %d", dcMax, maxValRange)
	}
	t.Logf("EVIDENCE bound DC dsa=%x dns=%s", w.dc.GetDsaGuid().GetValue(), w.dc.GetDnsHostname())

	// Fixtures.
	stamp := fmt.Sprint(time.Now().UnixNano() % 100_000_000)
	w.ou = "OU=t0446-" + stamp + "," + winDom
	w.add(t, w.ou, map[string][]string{"objectClass": {"top", "organizationalUnit"}})
	t.Cleanup(func() { // registered after the connection closers, so it runs before them
		w.delTree(w.ou)
		r, err := w.adm.Search(ldap.NewSearchRequest(w.ou, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", []string{"1.1"}, nil))
		if !ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			t.Errorf("dc1 NOT left clean: %s still there (err=%v, %v): delete it by hand", w.ou, err, r)
			return
		}
		t.Logf("EVIDENCE cleanup: %s and its %d contacts, 3 groups and user are gone from dc1", w.ou, bigMembers)
	})
	members := make([]string, bigMembers)
	for i := range members {
		members[i] = fmt.Sprintf("CN=m%04d,%s", i, w.ou)
		w.add(t, members[i], map[string][]string{"objectClass": {"top", "contact"}})
	}
	group := func(name string, n int) string {
		dn := "CN=" + name + "," + w.ou
		w.add(t, dn, map[string][]string{"objectClass": {"top", "group"}, "sAMAccountName": {name + stamp}})
		for lo := 0; lo < n; lo += 500 {
			mod := ldap.NewModifyRequest(dn, nil)
			mod.Add("member", members[lo:min(lo+500, n)])
			if err := w.adm.Modify(mod); err != nil {
				t.Fatalf("member batch at %d of %s: %v", lo, name, err)
			}
		}
		return dn
	}
	userDN := "CN=Müller\\, T" + stamp + "," + w.ou
	w.add(t, userDN, map[string][]string{"objectClass": {"top", "person", "organizationalPerson", "user"}, "sAMAccountName": {"t0446" + stamp}})
	exact, over, big := group("exact", maxValRange), group("over", maxValRange+1), group("big", bigMembers)

	// Reference: what the DC itself returns for an unranged `member` request - a ranged answer.
	// This is the Windows behaviour Samba lacks.
	raw, err := w.adm.Search(ldap.NewSearchRequest(big, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", []string{"member"}, nil))
	if err != nil || len(raw.Entries) != 1 {
		t.Fatalf("raw member read: %v", err)
	}
	var rangedName string
	for _, a := range raw.Entries[0].Attributes {
		t.Logf("EVIDENCE dc1 answers an unranged `member` read of the %d-member group with attribute %q (%d values)", bigMembers, a.Name, len(a.Values))
		if strings.HasPrefix(strings.ToLower(a.Name), "member;range=0-") && len(a.Values) == maxValRange {
			rangedName = a.Name
		}
	}
	if rangedName == "" {
		t.Fatal("dc1 did not return member;range=0-1499 for an unranged request")
	}

	want := func(n int) []string {
		out := make([]string, n)
		copy(out, members[:n])
		sort.Strings(out)
		return out
	}
	check := func(label, dn string, n int, wantChunks int, wantComplete bool) {
		t.Helper()
		hd, chunks, done, err := w.read(w.guid(t, dn), w.dc.GetDsaGuid(), false, "cn", "member")
		if err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		got := memberDNs(t, hd, chunks)
		if len(got) != n || len(chunks) != wantChunks || attrOf(hd, "member").GetComplete() != wantComplete {
			t.Fatalf("%s: %d values, %d chunks, complete=%v; want %d, %d, %v", label, len(got), len(chunks), attrOf(hd, "member").GetComplete(), n, wantChunks, wantComplete)
		}
		for i := range got {
			got[i] = strings.ToUpper(got[i])
		}
		wantU := want(n)
		for i := range wantU {
			wantU[i] = strings.ToUpper(wantU[i])
		}
		sort.Strings(got)
		sort.Strings(wantU)
		for i := range got {
			if got[i] != wantU[i] {
				t.Fatalf("%s: member set differs at %d: %q vs %q", label, i, got[i], wantU[i])
			}
		}
		if len(done.GetTruncatedAttributes()) != 0 {
			t.Fatalf("%s: truncated %v", label, done.GetTruncatedAttributes())
		}
		t.Logf("EVIDENCE %s: header %d values complete=%v, %d chunk(s), %d members total, set equals the planted set, none truncated", label, len(attrOf(hd, "member").GetValues()), attrOf(hd, "member").GetComplete(), len(chunks), len(got))
	}
	check("exactly MaxValRange (1500)", exact, maxValRange, 0, true)
	check("MaxValRange+1 (1501)", over, maxValRange+1, 1, false)
	check("3100 (1500+1500+100)", big, bigMembers, 2, false)

	// The pin: served by the pinned DC; an unpinned read reports the same DC; a foreign pin fails with no stream.
	hd, _, _, err := w.read(w.guid(t, userDN), w.dc.GetDsaGuid(), true, "cn", "userAccountControl", "whenCreated")
	if err != nil {
		t.Fatal(err)
	}
	if string(hd.GetObserved().GetDc().GetDsaGuid().GetValue()) != string(w.dc.GetDsaGuid().GetValue()) {
		t.Fatal("served by another DC")
	}
	if !strings.Contains(hd.GetEntry().GetDn().GetDisplayDn(), "Müller") || string(hd.GetEntry().GetParentGuid().GetValue()) != string(w.guid(t, w.ou).GetValue()) {
		t.Fatalf("dn %q / parent", hd.GetEntry().GetDn().GetDisplayDn())
	}
	if hd.GetTier0() == nil || hd.GetTier0().GetTier0() {
		t.Fatalf("ordinary user verdict %v", hd.GetTier0())
	}
	t.Logf("EVIDENCE pin: user read served by pinned dsa=%x, parent = planted OU, verdict tier0=false", hd.GetObserved().GetDc().GetDsaGuid().GetValue())
	other := write.GUIDToWire(guid.GUID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16})
	hd2, chunks2, done2, err := w.read(w.guid(t, userDN), other, true, "cn")
	if err == nil || hd2 != nil || len(chunks2) != 0 || done2 != nil {
		t.Fatalf("foreign pin served: err=%v", err)
	}
	t.Logf("EVIDENCE pin: a pin to another DSA GUID fails with no stream (%v)", err)
	if _, _, _, err := w.read(write.GUIDToWire(guid.GUID{9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9}), w.dc.GetDsaGuid(), true, "cn"); err == nil {
		t.Fatal("missing object read")
	}

	// Tier-0 verdicts from the classifier on the same DC.
	for _, c := range []struct {
		dn string
		t0 bool
	}{
		{"CN=Domain Admins,CN=Users," + winDom, true},
		{"CN=Administrators,CN=Builtin," + winDom, true},
		{"CN=DC1,OU=Domain Controllers," + winDom, true},
		{big, false},
	} {
		hd, _, _, err := w.read(w.guid(t, c.dn), w.dc.GetDsaGuid(), true, "cn")
		if err != nil {
			t.Fatalf("%s: %v", c.dn, err)
		}
		v := hd.GetTier0()
		t.Logf("EVIDENCE tier0 verdict %-52s tier0=%v basis=%v", c.dn[:min(len(c.dn), 52)], v.GetTier0(), v.GetBasis())
		if v.GetTier0() != c.t0 || (c.t0 && len(v.GetBasis()) == 0) || (!c.t0 && len(v.GetBasis()) != 0) {
			t.Fatalf("%s: verdict %v, want tier0=%v with a basis iff tier0", c.dn, v, c.t0)
		}
	}
	// A ranged read and a verdict in one call: Domain Admins' own member attribute.
	hd, chunks, _, err := w.read(w.guid(t, "CN=Domain Admins,CN=Users,"+winDom), w.dc.GetDsaGuid(), true, "cn", "member")
	if err != nil || !hd.GetTier0().GetTier0() || len(memberDNs(t, hd, chunks)) == 0 {
		t.Fatalf("Domain Admins with members and verdict: %v %v", err, hd.GetTier0())
	}
}
