//go:build lab && windowslab

package ad

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/skenzeriq/activediq/internal/directory/attr/guid"
	"github.com/skenzeriq/activediq/internal/directory/dn"
)

// DirSync primitive on the Windows lab (T-1257; CC-FEED-04, 20, 21). Samba cannot prove these: its
// DirSync code path differs (knowledge/development/architecture/connector-contract.md §10).
// Every test here RECORDS what dc1 does with t.Logf lines prefixed "OBSERVED" and asserts only what
// the contract requires; the run log is stored under knowledge/development/runbooks/windows-lab-runs/.
// Run under lab/windows/bin/with-dc1-lock; each test removes the objects it makes.

func winAdminConn(t *testing.T) *ldap.Conn {
	t.Helper()
	host := os.Getenv("WIN_LAB_DC_ADDR")
	if host == "" {
		t.Fatal("WIN_LAB_DC_ADDR is required (no default DC address, T-1279)")
	}
	pem, err := os.ReadFile(labFile(os.Getenv("WIN_LAB_CA"), ".win-lab-ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		t.Fatal("bad windows lab CA")
	}
	c, err := ldap.DialURL("ldaps://"+host+":636", ldap.DialWithTLSConfig(&tls.Config{RootCAs: pool, ServerName: winTLSName(), MinVersion: tls.VersionTLS12}))
	if err != nil {
		t.Fatalf("admin dial: %v", err)
	}
	t.Cleanup(func() { c.Close() })
	if err := c.Bind("Administrator@win.activediq.test", winEnv(t)["WIN_LAB_ADMIN_PASSWORD"]); err != nil {
		t.Fatalf("admin bind: %v", err)
	}
	return c
}

func proofFeedSession(t *testing.T) *Session {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cfg := winConfig(t, winEnv(t)["WIN_LAB_SVC_PASSWORD"], true)
	cfg.Schema = dirSyncLabSchema()
	s, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func proofNC(t *testing.T) dn.ObjectRef {
	t.Helper()
	d, err := dn.Parse(winBase, dn.Strict)
	if err != nil {
		t.Fatal(err)
	}
	return dn.DNRef(d)
}

func proofCycle(t *testing.T, s *Session, cookie []byte, attrs ...string) ([]ObjectChange, DirSyncPage, int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	var all []ObjectChange
	pages := 0
	last, err := s.DirSyncCycle(ctx, DirSyncRequest{NC: proofNC(t), Cookie: cookie, Attributes: attrs}, func(p DirSyncPage) error {
		pages++
		all = append(all, p.Changes...)
		return nil
	})
	if err != nil {
		t.Fatalf("dirsync: %v", err)
	}
	return all, last, pages
}

// winManagedOU makes a throwaway OU under OU=Managed (the connector identity's delegation) and removes
// it, with everything in it, at the end.
func winManagedOU(t *testing.T, adm *ldap.Conn, name string) string {
	t.Helper()
	d := "OU=" + name + ",OU=Managed," + winBase
	adminAdd(t, adm, d, map[string][]string{"objectClass": {"top", "organizationalUnit"}})
	t.Cleanup(func() {
		// One tree-delete (LDAP_SERVER_TREE_DELETE_OID, 1.2.840.113556.1.4.805): a search-then-delete loop stops at the
		// server's 1,000-entry search limit and strands objects in the lab (found in T-1257).
		if err := adm.Del(ldap.NewDelRequest(d, []ldap.Control{ldap.NewControlString("1.2.840.113556.1.4.805", true, "")})); err != nil {
			t.Errorf("cleanup of %s: %v", d, err)
		}
	})
	return d
}

func winGroupAttrs(sam string) map[string][]string {
	return map[string][]string{"objectClass": {"top", "group"}, "sAMAccountName": {sam}, "groupType": {"-2147483646"}}
}

// CC-FEED-20 (AC1): does the connector identity (a plain, delegated user) see the tombstone of a user
// deleted after a prime? The answer is recorded; the test fails only when a delete arrives as LIVE.
func TestWindowsLabDirSyncTombstoneVisibleToConnectorIdentity(t *testing.T) {
	adm := winAdminConn(t)
	s := proofFeedSession(t)
	ou := winManagedOU(t, adm, "t1257a"+time.Now().Format("150405"))
	_, prime, _ := proofCycle(t, s, nil)
	u := "CN=gone," + ou
	adminAdd(t, adm, u, userAttrs("t1257g"+time.Now().Format("150405")))
	ug := adminGUID(t, adm, u)
	cs, c1, _ := proofCycle(t, s, prime.Cookie)
	if c, ok := changeOf(cs, ug); !ok || c.State != StateLive {
		t.Fatalf("create not seen live by the connector identity: %+v ok=%v", c, ok)
	}
	if err := adm.Del(ldap.NewDelRequest(u, nil)); err != nil {
		t.Fatal(err)
	}
	cs, _, _ = proofCycle(t, s, c1.Cookie)
	c, ok := changeOf(cs, ug)
	t.Logf("OBSERVED CC-FEED-20 (Windows): connector identity sees the tombstone = %v (state=%d dn=%q)", ok, c.State, c.DN)
	// Required: when the tombstone is delivered it is DELETED (Recycle Bin on in dc1: isDeleted, not isRecycled), never LIVE.
	if ok && c.State != StateDeleted {
		t.Errorf("a delete arrived with state %d, want DELETED (%d): %+v", c.State, StateDeleted, c)
	}
}

// CC-FEED-04 (AC2): the removal encoding of a link value on Windows. decodeIncrementalName must accept
// whatever form dc1 sends, or the form is added to it. The raw attribute names are logged before decoding.
func TestWindowsLabDirSyncMemberRemovalEncoding(t *testing.T) {
	adm := winAdminConn(t)
	s := proofFeedSession(t)
	ou := winManagedOU(t, adm, "t1257m"+time.Now().Format("150405"))
	g := "CN=grp," + ou
	adminAdd(t, adm, g, winGroupAttrs("t1257grp"+time.Now().Format("150405")))
	gg := adminGUID(t, adm, g)
	u := "CN=m1," + ou
	adminAdd(t, adm, u, userAttrs("t1257m"+time.Now().Format("150405")))
	u2 := "CN=m2," + ou
	adminAdd(t, adm, u2, userAttrs("t1257n"+time.Now().Format("150405")))
	mod := ldap.NewModifyRequest(g, nil)
	mod.Add("member", []string{u, u2})
	if err := adm.Modify(mod); err != nil {
		t.Fatal(err)
	}
	_, prime, _ := proofCycle(t, s, nil, "member")

	mod = ldap.NewModifyRequest(g, nil)
	mod.Delete("member", []string{u})
	if err := adm.Modify(mod); err != nil {
		t.Fatal(err)
	}
	cs, c1, _ := proofCycle(t, s, prime.Cookie, "member")
	c, ok := changeOf(cs, gg)
	if !ok {
		t.Fatalf("group not in the feed after a member was removed (%d changes)", len(cs))
	}
	for _, a := range c.Attributes {
		t.Logf("OBSERVED CC-FEED-04 (Windows) removal: attribute %q op=%d values=%d", a.Name, a.Op, len(a.Values))
	}
	rem, ok := attrOf(c, "member", OpValuesRemoved)
	if !ok || len(rem.Values) != 1 || !eqDN(string(rem.Values[0]), u) {
		t.Fatalf("VALUES_REMOVED of the one removed member: %+v ok=%v (attrs %+v)", rem, ok, c.Attributes)
	}
	if _, set := attrOf(c, "member", OpSet); set {
		t.Error("removal arrived as a SET")
	}

	// Add then remove the other in separate cycles: addition form on Windows, and a second removal.
	mod = ldap.NewModifyRequest(g, nil)
	mod.Add("member", []string{u})
	if err := adm.Modify(mod); err != nil {
		t.Fatal(err)
	}
	cs, c2, _ := proofCycle(t, s, c1.Cookie, "member")
	c, _ = changeOf(cs, gg)
	add, ok := attrOf(c, "member", OpValuesAdded)
	t.Logf("OBSERVED CC-FEED-04 (Windows) addition: ok=%v values=%d", ok, len(add.Values))
	if !ok || len(add.Values) != 1 || !eqDN(string(add.Values[0]), u) {
		t.Fatalf("VALUES_ADDED: %+v ok=%v attrs=%+v", add, ok, c.Attributes)
	}
	mod = ldap.NewModifyRequest(g, nil)
	mod.Delete("member", []string{u, u2})
	if err := adm.Modify(mod); err != nil {
		t.Fatal(err)
	}
	cs, _, _ = proofCycle(t, s, c2.Cookie, "member")
	c, _ = changeOf(cs, gg)
	rem, ok = attrOf(c, "member", OpValuesRemoved)
	if !ok || len(rem.Values) != 2 {
		t.Fatalf("two removals in one cycle: %+v ok=%v attrs=%+v", rem, ok, c.Attributes)
	}
}

// CC-FEED-21 (AC3, last clause): a cycle larger than one DirSync response arrives as several pages with
// More set; the mid-cycle cookie_after resumes the rest and the union equals an uninterrupted run.
func TestWindowsLabDirSyncMidCycleCookieResumes(t *testing.T) {
	adm := winAdminConn(t)
	s := proofFeedSession(t)
	ou := winManagedOU(t, adm, "t1257p"+time.Now().Format("150405"))
	_, prime, _ := proofCycle(t, s, nil)
	const n = 2500
	big := strings.Repeat("x", 900) // inflate each change so the cycle passes the DC's byte limit
	for i := 0; i < n; i++ {
		d := fmt.Sprintf("CN=u%04d,%s", i, ou)
		a := userAttrs(fmt.Sprintf("t1257p%04d", i))
		a["description"] = []string{big}
		adminAdd(t, adm, d, a)
	}
	var pages []DirSyncPage
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	_, err := s.DirSyncCycle(ctx, DirSyncRequest{NC: proofNC(t), Cookie: prime.Cookie, Attributes: []string{"description"}}, func(p DirSyncPage) error {
		pages = append(pages, p)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("OBSERVED CC-FEED-21 (Windows): %d objects arrived in %d page(s); More on page 1 = %v", n, len(pages), len(pages) > 0 && pages[0].More)
	full := map[guid.GUID]bool{}
	for _, p := range pages {
		for _, c := range p.Changes {
			full[c.GUID] = true
		}
	}
	if len(full) < n {
		t.Fatalf("uninterrupted cycle carried %d objects, want at least %d", len(full), n)
	}
	if len(pages) < 2 {
		t.Logf("OBSERVED CC-FEED-21 (Windows): the %d-object cycle fit one page; mid-cycle resume NOT exercised", n)
		return
	}
	// resume from the cookie after page 1 only
	got := map[guid.GUID]bool{}
	for _, c := range pages[0].Changes {
		got[c.GUID] = true
	}
	cs, _, _ := proofCycle(t, s, pages[0].Cookie, "description")
	for _, c := range cs {
		got[c.GUID] = true
	}
	if len(got) != len(full) {
		t.Errorf("resume from the mid-cycle cookie gave %d objects, the uninterrupted cycle %d", len(got), len(full))
	}
	for g := range full {
		if !got[g] {
			t.Errorf("resume from the mid-cycle cookie lost %v", g)
		}
	}
}

// winDC1PS runs a PowerShell script on dc1 over WinRM (lab only, A-0025) through lab/windows/lib/dc1winrm.py.
// The caller holds with-dc1-lock. The script travels on stdin; the password never reaches argv or a log.
func winDC1PS(t *testing.T, script string) string {
	t.Helper()
	lib, err := filepath.Abs(filepath.Join("..", "..", "..", "lab", "windows", "lib"))
	if err != nil {
		t.Fatal(err)
	}
	const py = "import sys; sys.path.insert(0, sys.argv[1]); import dc1winrm; env, _p, addr = dc1winrm.load_env('t1257'); rc, out = dc1winrm.DC(env, addr).ps(sys.stdin.read()); print(out); sys.exit(0 if rc == 0 else 3)"
	cmd := exec.Command("python3", "-c", py, lib)
	cmd.Stdin = strings.NewReader(script)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	cmd.Env = os.Environ()
	if err := cmd.Run(); err != nil {
		t.Fatalf("dc1 powershell: %v\n%s", err, out.String())
	}
	return out.String()
}

// CC-FEED-22 (AC3): an ACL change that hides, then re-exposes, an object from the connector identity, and
// an inheritable-ACE change on a parent. The feed's behaviour is recorded; the contract's answer to any
// gap is the reconcile (§6.5), so the test asserts only that nothing arrives with a wrong state.
func TestWindowsLabDirSyncACLHideReexposeAndInheritance(t *testing.T) {
	adm := winAdminConn(t)
	s := proofFeedSession(t)
	stamp := time.Now().Format("150405")
	ou := winManagedOU(t, adm, "t1257acl"+stamp)
	hide := "CN=hideme," + ou
	adminAdd(t, adm, hide, userAttrs("t1257h"+stamp))
	hg := adminGUID(t, adm, hide)
	kid := "CN=kid," + ou
	adminAdd(t, adm, kid, userAttrs("t1257k"+stamp))
	kg := adminGUID(t, adm, kid)
	psq := func(d string) string { return strings.ReplaceAll(d, "'", "''") }
	svc := `WINLAB\svc-activediq`

	_, prime, _ := proofCycle(t, s, nil, "description")
	describe := func(d, v string) {
		m := ldap.NewModifyRequest(d, nil)
		m.Replace("description", []string{v})
		if err := adm.Modify(m); err != nil {
			t.Fatal(err)
		}
	}

	// control: before any ACE the same kind of modification IS in the feed, so a later absence is the ACE.
	describe(hide, "control-"+stamp)
	cs, prime, _ := proofCycle(t, s, prime.Cookie, "description")
	if _, ok := changeOf(cs, hg); !ok {
		t.Fatal("control: a visible modify did not reach the connector identity")
	}
	describe(kid, "control-"+stamp)
	cs, prime, _ = proofCycle(t, s, prime.Cookie, "description")
	if _, ok := changeOf(cs, kg); !ok {
		t.Fatal("control: a visible child modify did not reach the connector identity")
	}

	// 1. hide: deny the connector identity everything on the object, then change it while hidden.
	if out := winDC1PS(t, fmt.Sprintf("dsacls '%s' /D '%s:GA'", psq(hide), svc)); !strings.Contains(out, "Deny") || !strings.Contains(strings.ToLower(out), "svc-activediq") {
		t.Fatalf("the deny ACE was not applied:\n%s", out)
	}
	t.Cleanup(func() { winDC1PS(t, fmt.Sprintf("dsacls '%s' /R '%s' | Out-Null", psq(hide), svc)) })
	cs, c1, _ := proofCycle(t, s, prime.Cookie, "description")
	c, seen := changeOf(cs, hg)
	t.Logf("OBSERVED CC-FEED-22 (Windows) hide: after the deny ACE the object is in the feed = %v (state=%d); the ACL write itself reached the connector identity as a change = %v", seen, c.State, seen)
	if seen && c.State != StateLive {
		t.Errorf("hidden object arrived with state %d", c.State)
	}
	describe(hide, "while-hidden-"+stamp)
	cs, c2, _ := proofCycle(t, s, c1.Cookie, "description")
	_, seen = changeOf(cs, hg)
	t.Logf("OBSERVED CC-FEED-22 (Windows) hidden modify: a change made while hidden is in the feed = %v", seen)
	if seen {
		t.Error("an object the identity cannot read leaked a change")
	}

	// 2. re-expose: remove the deny. Does the object come back without any further change to it?
	winDC1PS(t, fmt.Sprintf("dsacls '%s' /R '%s' | Out-Null", psq(hide), svc))
	cs, c3, _ := proofCycle(t, s, c2.Cookie, "description")
	c, seen = changeOf(cs, hg)
	t.Logf("OBSERVED CC-FEED-22 (Windows) re-expose: the object reappears on the next cycle = %v (state=%d)", seen, c.State)
	if !seen {
		t.Logf("OBSERVED CC-FEED-22 (Windows): re-exposure alone is NOT announced; the missed change (%q) is found only by the reconcile (§6.5)", "while-hidden-"+stamp)
	}

	describe(hide, "after-reexpose-"+stamp)
	cs, c3, _ = proofCycle(t, s, c3.Cookie, "description")
	if _, ok := changeOf(cs, hg); !ok {
		t.Error("after the deny was removed a new modify still does not reach the connector identity")
	}

	// 3. inheritable ACE on the parent: deny read of the children, inherited down; then remove it.
	if out := winDC1PS(t, fmt.Sprintf("dsacls '%s' /I:T /D '%s:GR'", psq(ou), svc)); !strings.Contains(out, "Deny") || !strings.Contains(strings.ToLower(out), "svc-activediq") {
		t.Fatalf("the inheritable deny ACE was not applied:\n%s", out)
	}
	t.Cleanup(func() { winDC1PS(t, fmt.Sprintf("dsacls '%s' /R '%s' | Out-Null", psq(ou), svc)) })
	cs, c4, _ := proofCycle(t, s, c3.Cookie, "description")
	_, kidSeen := changeOf(cs, kg)
	t.Logf("OBSERVED CC-FEED-22 (Windows) inheritable deny on the parent: the child is in the feed = %v (cycle carried %d changes)", kidSeen, len(cs))
	describe(kid, "child-while-denied-"+stamp)
	cs, c5, _ := proofCycle(t, s, c4.Cookie, "description")
	_, kidSeen = changeOf(cs, kg)
	t.Logf("OBSERVED CC-FEED-22 (Windows) child modified under the inherited deny: in the feed = %v", kidSeen)
	if kidSeen {
		t.Error("a child the identity cannot read leaked a change")
	}
	winDC1PS(t, fmt.Sprintf("dsacls '%s' /R '%s' | Out-Null", psq(ou), svc))
	cs, _, _ = proofCycle(t, s, c5.Cookie, "description")
	_, kidSeen = changeOf(cs, kg)
	t.Logf("OBSERVED CC-FEED-22 (Windows) inheritable ACE removed: the child reappears = %v", kidSeen)
}
