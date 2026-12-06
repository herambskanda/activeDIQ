//go:build lab && windowslab

package write

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/skenzeriq/activediq/internal/connector/ad"
	adprov "github.com/skenzeriq/activediq/internal/connector/provider/ad"
	"github.com/skenzeriq/activediq/internal/directory/client"
	"github.com/skenzeriq/activediq/internal/directory/dn"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/secret"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// Object move, rename and restore on the Windows lab DC (T-1640): CC-WK-12 and 14 (W), 16, 17 and 18 (W)
// and the deleted-object classifier wired by T-1624. Samba has no Recycle Bin, so these cannot pass there.
//
//	lab/windows/bin/restore-verify            (takes the dc1 lock, grants and reverts the container ownership)
//
// Needs WIN_LAB_ENV, WIN_LAB_CA and WIN_LAB_DC_ADDR as the windows lab tests in internal/connector/ad do.
// TestWinRestoreNoGrant runs with the Deleted Objects container as found (owner SYSTEM); every other
// TestWin* needs the wrapper's phase "grant" (owner Domain Admins, so the descriptor is readable).

const (
	objWinDom = "DC=win,DC=activediq,DC=test"
	winName   = "dc1.win.activediq.test"
)

func obj_winEnvFile(t *testing.T) map[string]string {
	t.Helper()
	p := os.Getenv("WIN_LAB_ENV")
	if p == "" {
		p = "../../../lab/windows/.win-lab.env"
	}
	f, err := os.Open(p)
	if err != nil {
		t.Fatalf("windows lab env file: %v", err)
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

func newWinObj(t *testing.T) *labObj {
	t.Helper()
	env := obj_winEnvFile(t)
	host := os.Getenv("WIN_LAB_DC_ADDR")
	if host == "" {
		host = env["WIN_LAB_DC_ADDR"]
	}
	if host == "" {
		t.Fatal("WIN_LAB_DC_ADDR is not set and the env file has none")
	}
	caPath := os.Getenv("WIN_LAB_CA")
	if caPath == "" {
		caPath = "../../../lab/windows/.win-lab-ca.pem"
	}
	pem, err := os.ReadFile(caPath)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		t.Fatal("bad windows lab CA")
	}
	const bind = "Administrator@win.activediq.test"
	pw := env["WIN_LAB_ADMIN_PASSWORD"]
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	t.Cleanup(cancel)
	sess, err := ad.Open(ctx, ad.Config{Servers: []string{host + ":636"}, ServerName: winName, RootCAs: pool, PageSize: 500,
		Credential: ad.Credential{BindName: bind, Password: secret.FromBytes([]byte(pw))}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sess.Close() })
	admin, err := ldap.DialURL("ldaps://"+host+":636", ldap.DialWithTLSConfig(&tls.Config{RootCAs: pool, ServerName: winName}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.Close() })
	if err := admin.Bind(bind, pw); err != nil {
		t.Fatal(err)
	}
	book, _ := NewGateBook(&memBaseline{}, time.Now)
	run := passRun(nil)
	run.CompletedAt = time.Now()
	book.Complete(connID, run)
	prov := adprov.NewADProvider(sess, nil, adIdentity(), &memPins{})
	prov.Self = dn.DNRef(mustParseDN(t, "CN=Administrator,CN=Users,"+objWinDom))
	prov.Dynamic = &stubGuard{}
	dc, err := prov.BoundDC(ctx)
	if err != nil {
		t.Fatal(err)
	}
	h, err := New(prov, book, WithRecorder(&memRecorder{}))
	if err != nil {
		t.Fatal(err)
	}
	return &labObj{ctx: ctx, sess: sess, admin: admin, h: h, dc: dc, dom: labGUID(t, ctx, sess, objWinDom), base: objWinDom}
}

func winSfx() string { return fmt.Sprint(time.Now().UnixNano() % 1_000_000) }

// CC-WK-12 (W): move between two non-Tier-0 OUs; the Tier-0 refusals ride along.
func TestWinObjectMove(t *testing.T) { objectMove(t, newWinObj(t)) }

// CC-WK-14 (W): rename keeps sAMAccountName; special-character RDNs; NameInUse.
func TestWinObjectRename(t *testing.T) { objectRename(t, newWinObj(t)) }

func restoreChange(l *labObj, parent guidT, rdn string) (*connectorv1.WriteChange, []step.Attr) {
	ch := &connectorv1.WriteChange{Change: &connectorv1.WriteChange_ObjectRestore{ObjectRestore: &connectorv1.ObjectRestore{
		NewParent: l.target(parent), RdnValue: rdn}}}
	return ch, []step.Attr{{Name: client.AttrNewParent, Values: []string{parent.String()}},
		{Name: client.AttrNewParentNC, Values: []string{l.dom.String()}}, {Name: client.AttrRDN, Values: []string{rdn}}}
}

// forget deletes whatever DN the object has at the end of the test (a restore moves it).
func (l *labObj) forget(t *testing.T, id guidT) {
	t.Cleanup(func() {
		if st, err := l.sess.ObjectState(l.ctx, id); err == nil {
			_ = l.admin.Del(ldap.NewDelRequest(st.DN.String(), nil))
		}
	})
}

func (l *labObj) del(t *testing.T, dnText string) {
	t.Helper()
	if err := l.admin.Del(ldap.NewDelRequest(dnText, nil)); err != nil {
		t.Fatal(err)
	}
}

// CC-WK-16 and 18 (W), acceptance 1: restore through connector Apply to the last known parent and to
// a new one, attributes and links back, read-back confirmed, the repeat is ALREADY_APPLIED.
func TestWinRestore(t *testing.T) {
	l := newWinObj(t)
	sfx := winSfx()
	kind := connectorv1.WriteKind_WRITE_KIND_OBJECT_RESTORE
	ouOld := l.add(t, "OU=wk16old"+sfx+","+objWinDom, []string{"top", "organizationalUnit"}, nil)
	ouNew := l.add(t, "OU=wk16new"+sfx+","+objWinDom, []string{"top", "organizationalUnit"}, nil)
	grp := l.add(t, "CN=wk16grp"+sfx+",OU=wk16old"+sfx+","+objWinDom, []string{"top", "group"}, nil)
	grpDN := "CN=wk16grp" + sfx + ",OU=wk16old" + sfx + "," + objWinDom

	for _, c := range []struct {
		name   string
		parent *guidT // nil: the last known parent
	}{{"old", nil}, {"new", &ouNew}} {
		n, cls, at := labUser("wk16" + c.name + sfx)
		at["description"] = []string{"keep me"}
		at["department"] = []string{"restore-proof"}
		userDN := "CN=" + n + ",OU=wk16old" + sfx + "," + objWinDom
		u := l.add(t, userDN, cls, at)
		l.forget(t, u)
		m := ldap.NewModifyRequest(grpDN, nil)
		m.Add("member", []string{userDN})
		if err := l.admin.Modify(m); err != nil {
			t.Fatal(err)
		}
		l.del(t, userDN)

		parent := ouOld
		if c.parent != nil {
			parent = *c.parent
		}
		ch, attrs := restoreChange(l, parent, n)
		p, err := l.plan(kind, u, ch, u, parent)
		if err != nil || p.GetNoOp() {
			t.Fatalf("%s plan: %v %v %v", c.name, p, err, labDetail(err))
		}
		a, err := l.apply(kind, client.DigestObjectRestore, attrs, u, ch, p.Precondition, u, parent)
		if err != nil || a.GetOutcome() != connectorv1.ApplyOutcome_APPLY_OUTCOME_APPLIED {
			t.Fatalf("%s apply: %v %v %v", c.name, a, err, labDetail(err))
		}
		st, err := l.sess.ObjectState(l.ctx, u)
		if err != nil || st.Parent != parent {
			t.Fatalf("%s: parent %v, want %v (%v)", c.name, st.Parent, parent, err)
		}
		e, err := l.sess.Read(l.ctx, dn.GUIDRef(u), []string{"description", "department", "sAMAccountName", "isDeleted", "memberOf"}, ad.ReadOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if len(e.Strings("isDeleted")) != 0 {
			t.Errorf("%s: still deleted", c.name)
		}
		if got := e.Strings("description"); len(got) != 1 || got[0] != "keep me" {
			t.Errorf("%s: description %v", c.name, got)
		}
		if got := e.Strings("department"); len(got) != 1 || got[0] != "restore-proof" {
			t.Errorf("%s: department %v", c.name, got)
		}
		found := false
		for _, g := range e.Strings("memberOf") {
			found = found || strings.EqualFold(g, grpDN)
		}
		t.Logf("%s: restored under %s; description/department kept; memberOf %v (group link back: %v)", c.name, st.DN, e.Strings("memberOf"), found)
		if !found {
			t.Errorf("%s: group link not restored: %v", c.name, e.Strings("memberOf"))
		}
		// CC-WK-18: retried after success.
		p, err = l.plan(kind, u, ch, u, parent)
		if err != nil || !p.GetNoOp() {
			t.Fatalf("%s replan: %v %v", c.name, p, err)
		}
		a, err = l.apply(kind, client.DigestObjectRestore, attrs, u, ch, p.Precondition, u, parent)
		if err != nil || a.GetOutcome() != connectorv1.ApplyOutcome_APPLY_OUTCOME_ALREADY_APPLIED {
			t.Fatalf("%s retry: %v %v", c.name, a, err)
		}
	}
	_ = grp
}

// Acceptance 2 and CC-WK-17 (W): a deleted object that classifies tier0 on Windows is refused
// fail-closed before any write; the refusals cover each basis on directory-engineer's list.
func TestWinRestoreTier0Refused(t *testing.T) {
	l := newWinObj(t)
	sfx := winSfx()
	kind := connectorv1.WriteKind_WRITE_KIND_OBJECT_RESTORE
	ou := l.add(t, "OU=wk17"+sfx+","+objWinDom, []string{"top", "organizationalUnit"}, nil)
	user := []string{"top", "person", "organizationalPerson", "user"}
	comp := []string{"top", "person", "organizationalPerson", "user", "computer"}

	type tc struct {
		name  string
		class []string
		attrs map[string][]string
		after func(t *testing.T, dnText string)
	}
	modUser := func(dnText string, f func(m *ldap.ModifyRequest)) {
		m := ldap.NewModifyRequest(dnText, nil)
		f(m)
		if err := l.admin.Modify(m); err != nil {
			t.Fatal(err)
		}
	}
	cases := []tc{
		{"domain-admin-member", user, map[string][]string{"sAMAccountName": {"wk17da" + sfx}}, func(t *testing.T, d string) {
			modUser("CN=Domain Admins,CN=Users,"+objWinDom, func(m *ldap.ModifyRequest) { m.Add("member", []string{d}) })
		}},
		{"dc-computer", comp, map[string][]string{"sAMAccountName": {"WK17DC" + sfx + "$"}, "userAccountControl": {"8192"}}, nil},
		{"trusted-for-delegation", user, map[string][]string{"sAMAccountName": {"wk17td" + sfx}}, func(t *testing.T, d string) {
			modUser(d, func(m *ldap.ModifyRequest) { m.Replace("userAccountControl", []string{fmt.Sprint(0x202 | 0x80000)}) })
		}},
		{"adminCount-1", user, map[string][]string{"sAMAccountName": {"wk17ac" + sfx}}, func(t *testing.T, d string) {
			modUser(d, func(m *ldap.ModifyRequest) { m.Replace("adminCount", []string{"1"}) })
		}},
	}
	for _, c := range cases {
		n := "wk17" + c.name + sfx
		d := "CN=" + n + ",OU=wk17" + sfx + "," + objWinDom
		u := l.add(t, d, c.class, c.attrs)
		if c.after != nil {
			c.after(t, d)
		}
		l.del(t, d)
		ch, _ := restoreChange(l, ou, n)
		_, err := l.plan(kind, u, ch, u, ou)
		if err == nil {
			t.Errorf("%s: restore planned, want TIER0_REFUSED", c.name)
			continue
		}
		ce := connErr(t, err)
		t.Logf("%s: %s %v", c.name, ce.GetCode(), ce.GetTier0Refused())
		if ce.GetCode() != connectorv1.ErrorCode_ERROR_CODE_TIER0_REFUSED {
			t.Errorf("%s: got %s (%s), want TIER0_REFUSED", c.name, ce.GetCode(), ce.GetMessage())
		}
		if st := ce.GetTier0Refused().GetStage(); st != connectorv1.Tier0RefusalStage_TIER0_REFUSAL_STAGE_LIVE_REREAD {
			t.Errorf("%s: refused at stage %s, want LIVE_REREAD (the classifier, not a missing context)", c.name, st)
		}
		// Still deleted: nothing was written.
		if st, err := l.sess.DeletedObjectState(l.ctx, u); err != nil || !st.Deleted {
			t.Errorf("%s: object no longer deleted after a refused restore (%v)", c.name, err)
		}
	}

	// A new parent that is Tier-0 (the Domain Controllers OU) for an ordinary deleted user.
	n, cls, at := labUser("wk17np" + sfx)
	d := "CN=" + n + ",OU=wk17" + sfx + "," + objWinDom
	u := l.add(t, d, cls, at)
	l.del(t, d)
	dcOU := labGUID(t, l.ctx, l.sess, "OU=Domain Controllers,"+objWinDom)
	ch, _ := restoreChange(l, dcOU, n)
	_, err := l.plan(kind, u, ch, u, dcOU)
	wantTier0(t, err, connectorv1.Tier0RefusalStage_TIER0_REFUSAL_STAGE_LIVE_REREAD)

	// Never existed: OBJECT_NOT_FOUND.
	ch, _ = restoreChange(l, ou, "ghost")
	_, err = l.plan(kind, mk(200), ch, mk(200), ou)
	if c := connErr(t, err).GetCode(); c != connectorv1.ErrorCode_ERROR_CODE_OBJECT_NOT_FOUND {
		t.Errorf("unknown GUID: %s", c)
	}
}

// Acceptance 2: with List Contents on Deleted Objects not proven (container as found, owner SYSTEM,
// descriptor unreadable) the restore is INSUFFICIENT_RIGHTS, never OBJECT_NOT_FOUND and never planned.
func TestWinRestoreNoGrant(t *testing.T) {
	l := newWinObj(t)
	sfx := winSfx()
	ou := l.add(t, "OU=wk17ng"+sfx+","+objWinDom, []string{"top", "organizationalUnit"}, nil)
	n, cls, at := labUser("wk17ng" + sfx)
	d := "CN=" + n + ",OU=wk17ng" + sfx + "," + objWinDom
	u := l.add(t, d, cls, at)
	l.del(t, d)
	ch, _ := restoreChange(l, ou, n)
	_, err := l.plan(connectorv1.WriteKind_WRITE_KIND_OBJECT_RESTORE, u, ch, u, ou)
	if c := connErr(t, err).GetCode(); c != connectorv1.ErrorCode_ERROR_CODE_INSUFFICIENT_RIGHTS {
		t.Fatalf("got %s, want INSUFFICIENT_RIGHTS", c)
	}
}
