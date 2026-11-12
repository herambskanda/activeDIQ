//go:build lab && windowslab

package write

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/go-ldap/ldap/v3"
	"google.golang.org/grpc/status"

	"github.com/skenzeriq/activediq/internal/connector/ad"
	"github.com/skenzeriq/activediq/internal/connector/tier0"
	"github.com/skenzeriq/activediq/internal/directory/accountkind"
	"github.com/skenzeriq/activediq/internal/directory/attr/guid"
	"github.com/skenzeriq/activediq/internal/directory/dn"
	"github.com/skenzeriq/activediq/internal/platform/operation/digest"
	"github.com/skenzeriq/activediq/internal/platform/secret"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// T-1638: the four account write kinds (T-1583) through the real connector Handler (Plan, Apply)
// against the Windows Server lab DC, which Samba cannot stand in for: the policy-hints control, the
// lockoutTime replace-0 and userAccountControl delete-old/add-new modify forms, and Windows reset
// semantics. Cases: CC-WK-19 (reset), CC-WK-21 (retried reset), CC-WK-24 (unlock), CC-WK-26 (enable,
// stale userAccountControl) and the disable twin of 26.
//
// Run under the dc1 lock (windows-lab.md §10):
//
//	lab/windows/bin/with-dc1-lock -- go test -tags 'lab windowslab' ./internal/connector/write -run TestWindowsLabAccount -v
//
// The directory is real; the only stand-in is the dynamic-group property guard (an allowing one), whose
// logic is covered by propwrite_test.go and needs a closure snapshot this test does not build.

const (
	wlBase    = "DC=win,DC=activediq,DC=test"
	wlManaged = "OU=Managed," + wlBase
	wlUPN     = "win.activediq.test"
)

type wlRig struct {
	t     *testing.T
	ctx   context.Context
	admin *ldap.Conn
	sess  *ad.Session
	h     *Handler
	dc    *connectorv1.DcIdentity
	addr  string
	name  string
	pool  *x509.CertPool
}

func wlEnv(t *testing.T) map[string]string {
	t.Helper()
	p := os.Getenv("WIN_LAB_ENV")
	if p == "" {
		p = filepath.Join("..", "..", "..", "lab", "windows", ".win-lab.env")
	}
	f, err := os.Open(p)
	if err != nil {
		t.Fatalf("windows lab env missing (T-1638 needs dc1): %v", err)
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

func newWLRig(t *testing.T) *wlRig {
	t.Helper()
	env := wlEnv(t)
	addr := os.Getenv("WIN_LAB_DC_ADDR")
	if addr == "" {
		addr = env["WIN_LAB_DC_ADDR"]
	}
	if addr == "" {
		t.Fatal("WIN_LAB_DC_ADDR is required (windows-lab.md §10): there is no default")
	}
	caPath := os.Getenv("WIN_LAB_CA")
	if caPath == "" {
		caPath = filepath.Join("..", "..", "..", "lab", "windows", ".win-lab-ca.pem")
	}
	pem, err := os.ReadFile(caPath)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		t.Fatal("bad windows lab CA")
	}
	tlsName := os.Getenv("WIN_LAB_TLS_NAME")
	if tlsName == "" {
		tlsName = "dc1.win.activediq.test"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	t.Cleanup(cancel)
	sess, err := ad.Open(ctx, ad.Config{
		Servers: []string{addr + ":636"}, ServerName: tlsName, RootCAs: pool, PageSize: 500,
		Credential: ad.Credential{BindName: "svc-activediq@" + wlUPN, Password: secret.FromBytes([]byte(env["WIN_LAB_SVC_PASSWORD"]))},
	})
	if err != nil {
		t.Fatalf("open svc session: %v", err)
	}
	t.Cleanup(func() { sess.Close() })
	admin, err := ldap.DialURL("ldaps://"+addr+":636", ldap.DialWithTLSConfig(&tls.Config{RootCAs: pool, ServerName: tlsName}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.Close() })
	if err := admin.Bind("Administrator@"+wlUPN, env["WIN_LAB_ADMIN_PASSWORD"]); err != nil {
		t.Fatal(err)
	}
	prov := NewADProvider(sess, nil, adIdentity(), &memPins{})
	prov.Dynamic = &stubGuard{}
	dc, err := prov.BoundDC(ctx)
	if err != nil {
		t.Fatal(err)
	}
	book, _ := NewGateBook(&memBaseline{}, time.Now)
	run := passRun(nil)
	run.CompletedAt = time.Now()
	book.Complete(connID, run)
	h, err := New(prov, book, WithRecorder(&memRecorder{}))
	if err != nil {
		t.Fatal(err)
	}
	return &wlRig{t: t, ctx: ctx, admin: admin, sess: sess, h: h, dc: dc, addr: addr, name: tlsName, pool: pool}
}

func pwdBytes(pw string) []byte {
	u := utf16.Encode([]rune(`"` + pw + `"`))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[2*i:], c)
	}
	return b
}

// newUser creates a throwaway user under OU=Managed as Administrator (the setup is the lab's, not
// the connector's), with the given password, and removes it on cleanup.
func (r *wlRig) newUser(pw, pso string) (userDN string, id guid.GUID, sam string) {
	r.t.Helper()
	sam = fmt.Sprintf("t1638-%d", time.Now().UnixNano()%100_000_000)
	userDN = "CN=" + sam + "," + wlManaged
	add := ldap.NewAddRequest(userDN, nil)
	add.Attribute("objectClass", []string{"top", "person", "organizationalPerson", "user"})
	add.Attribute("sAMAccountName", []string{sam})
	add.Attribute("userPrincipalName", []string{sam + "@" + wlUPN})
	add.Attribute("userAccountControl", []string{"514"})
	if err := r.admin.Add(add); err != nil {
		r.t.Fatalf("add %s: %v", userDN, err)
	}
	r.t.Cleanup(func() { _ = r.admin.Del(ldap.NewDelRequest(userDN, nil)) })
	pm := ldap.NewModifyRequest(pso, nil)
	pm.Add("msDS-PSOAppliesTo", []string{userDN}) // before the password is set, so its pwdLastSet is judged by this policy
	if err := r.admin.Modify(pm); err != nil {
		r.t.Fatalf("apply PSO: %v", err)
	}
	m := ldap.NewModifyRequest(userDN, nil)
	m.Replace("unicodePwd", []string{string(pwdBytes(pw))})
	if err := r.admin.Modify(m); err != nil {
		r.t.Fatalf("set initial password: %v", err)
	}
	m = ldap.NewModifyRequest(userDN, nil)
	m.Replace("userAccountControl", []string{"512"})
	if err := r.admin.Modify(m); err != nil {
		r.t.Fatal(err)
	}
	ref, err := dn.ParseObjectRef(userDN)
	if err != nil {
		r.t.Fatal(err)
	}
	e, err := tier0.SessionDirectory{S: r.sess}.Get(r.ctx, ref, []string{"objectGUID"})
	if err != nil {
		r.t.Fatal(err)
	}
	id, err = e.GUID()
	if err != nil {
		r.t.Fatal(err)
	}
	return userDN, id, sam
}

// newPSO creates a fine-grained password policy for the test's users (the domain policy is left as
// found) and removes it on cleanup. thresholds: lockout after 3 bad passwords; minAge is in days.
func (r *wlRig) newPSO(tag string, minAgeDays int64, precedence int) string {
	r.t.Helper()
	psoDN := fmt.Sprintf("CN=t1638-%s-%d,CN=Password Settings Container,CN=System,%s", tag, time.Now().UnixNano()%100_000_000, wlBase)
	add := ldap.NewAddRequest(psoDN, nil)
	add.Attribute("objectClass", []string{"msDS-PasswordSettings"})
	for k, v := range map[string]string{
		"msDS-PasswordSettingsPrecedence":          strconv.Itoa(precedence),
		"msDS-PasswordReversibleEncryptionEnabled": "FALSE",
		"msDS-PasswordHistoryLength":               "24",
		"msDS-PasswordComplexityEnabled":           "TRUE",
		"msDS-MinimumPasswordLength":               "8",
		"msDS-MinimumPasswordAge":                  strconv.FormatInt(-minAgeDays*864000000000, 10),
		"msDS-MaximumPasswordAge":                  "-36288000000000",
		"msDS-LockoutThreshold":                    "3",
		"msDS-LockoutObservationWindow":            "-18000000000",
		"msDS-LockoutDuration":                     "-18000000000",
	} {
		add.Attribute(k, []string{v})
	}
	if err := r.admin.Add(add); err != nil {
		r.t.Fatalf("add PSO: %v", err)
	}
	r.t.Cleanup(func() { _ = r.admin.Del(ldap.NewDelRequest(psoDN, nil)) })
	return psoDN
}

func (r *wlRig) attr(userDN, a string) int64 {
	r.t.Helper()
	res, err := r.admin.Search(ldap.NewSearchRequest(userDN, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", []string{a}, nil))
	if err != nil || len(res.Entries) != 1 {
		r.t.Fatalf("read %s: %v", a, err)
	}
	v, _ := strconv.ParseInt(res.Entries[0].GetAttributeValue(a), 10, 64)
	return v
}

func (r *wlRig) setUAC(userDN string, v int64) {
	r.t.Helper()
	m := ldap.NewModifyRequest(userDN, nil)
	m.Replace("userAccountControl", []string{strconv.FormatInt(v, 10)})
	if err := r.admin.Modify(m); err != nil {
		r.t.Fatal(err)
	}
}

func (r *wlRig) canBind(sam, pw string) bool {
	c, err := ldap.DialURL("ldaps://"+r.addr+":636", ldap.DialWithTLSConfig(&tls.Config{RootCAs: r.pool, ServerName: r.name}))
	if err != nil {
		r.t.Fatal(err)
	}
	defer c.Close()
	return c.Bind(sam+"@"+wlUPN, pw) == nil
}

func (r *wlRig) tier0Ctx(id guid.GUID) *connectorv1.Tier0Context {
	return &connectorv1.Tier0Context{Tier0Revision: 1, Statements: []*connectorv1.CorrelationStatement{noLink(id, time.Now())}}
}

func specOf(t *testing.T, key string) accountkind.Spec {
	t.Helper()
	for _, sp := range accountkind.Specs() {
		if sp.Key == key {
			return sp
		}
	}
	t.Fatalf("no spec %q", key)
	return accountkind.Spec{}
}

// planApply runs Plan and builds the Apply the server would send from its answer. The returned apply
// can be sent more than once (a retry).
func (r *wlRig) planApply(sp accountkind.Spec, id guid.GUID, pw string, mustChange bool) (*connectorv1.PlanResponse, *connectorv1.ApplyRequest) {
	r.t.Helper()
	var attrs []digest.Attr
	if sp.Key == accountkind.KeyResetPassword {
		attrs = []digest.Attr{{Name: accountkind.AttrMustChange, Values: []string{strconv.FormatBool(mustChange)}}, {Name: accountkind.AttrSecret, Secret: true}}
	}
	ch, err := accountkind.ChangeFromAttrs(sp.Key, attrs)
	if err != nil {
		r.t.Fatal(err)
	}
	p := planReq(id, r.tier0Ctx(id))
	p.Dc = &connectorv1.DcSelection{PinnedDsaGuid: r.dc.GetDsaGuid()}
	p.Kind, p.Change, p.Target.NcGuid = sp.Kind, ch, ncWire
	pr, err := r.h.Plan(r.ctx, p)
	if err != nil {
		r.t.Fatalf("%s plan: %v", sp.Key, err)
	}
	a := applyReq(id, r.tier0Ctx(id))
	a.Kind, a.Change, a.Target.NcGuid = sp.Kind, ch, ncWire
	a.Precondition = pr.GetPrecondition()
	a.Precondition.Dc = r.dc
	if sp.Key == accountkind.KeyResetPassword {
		a.SecretInput = &connectorv1.SecretValue{Material: []byte(pw)}
	}
	a.PlanDigest = clientDigest(sp, a, attrs)
	return pr, a
}

// send clones the request (the connector wipes the secret buffer) and applies it.
func (r *wlRig) send(a *connectorv1.ApplyRequest, pw string) (*connectorv1.ApplyResponse, error) {
	if a.SecretInput != nil {
		a.SecretInput = &connectorv1.SecretValue{Material: []byte(pw)}
	}
	return r.h.Apply(r.ctx, a)
}

func wantOutcome(t *testing.T, what string, resp *connectorv1.ApplyResponse, err error, want connectorv1.ApplyOutcome) {
	t.Helper()
	if err != nil {
		if st, ok := status.FromError(err); ok {
			for _, d := range st.Details() {
				if ce, ok := d.(*connectorv1.ConnectorError); ok {
					t.Fatalf("%s: %s rule=%q field=%q", what, ce.GetCode(), ce.GetRejectedInput().GetRuleId(), ce.GetRejectedInput().GetField())
				}
			}
		}
		t.Fatalf("%s: %v", what, err)
	}
	if resp.GetOutcome() != want {
		t.Fatalf("%s: outcome %s, want %s", what, resp.GetOutcome(), want)
	}
	if len(resp.GetReadBack().GetAttributes()) == 0 {
		t.Fatalf("%s: no read-back", what)
	}
}

func wantCode(t *testing.T, what string, err error, want connectorv1.ErrorCode) *connectorv1.ConnectorError {
	t.Helper()
	ce := connErr(t, err)
	if ce.GetCode() != want {
		t.Fatalf("%s: code %s, want %s", what, ce.GetCode(), want)
	}
	return ce
}

const (
	uacNormal  = 512
	uacDisable = 2
	uacNoExp   = 0x10000
	goodPW1    = "Lab-1638-Pw-Alpha-9x!"
	goodPW2    = "Lab-1638-Pw-Bravo-7y!"
)

// CC-WK-26 (enable) and its disable twin, AC1 and AC2: delete-old/add-new userAccountControl.
func TestWindowsLabAccountDisableEnable(t *testing.T) {
	r := newWLRig(t)
	userDN, id, _ := r.newUser(goodPW1, r.newPSO("de", 0, 1001))
	dis, en := specOf(t, accountkind.KeyDisable), specOf(t, accountkind.KeyEnable)

	pr, a := r.planApply(dis, id, "", false)
	if pr.GetNoOp() {
		t.Fatal("plan of disable on an enabled user is a no-op")
	}
	resp, err := r.send(a, "")
	wantOutcome(t, "disable", resp, err, connectorv1.ApplyOutcome_APPLY_OUTCOME_APPLIED)
	if got := r.attr(userDN, "userAccountControl"); got != uacNormal|uacDisable {
		t.Fatalf("userAccountControl %d after disable, want %d", got, uacNormal|uacDisable)
	}
	resp, err = r.send(a, "") // the retry
	wantOutcome(t, "disable retry", resp, err, connectorv1.ApplyOutcome_APPLY_OUTCOME_ALREADY_APPLIED)

	// AC2 / CC-WK-26: another bit changed by a second writer between Plan and Apply.
	_, a = r.planApply(en, id, "", false)
	r.setUAC(userDN, uacNormal|uacDisable|uacNoExp)
	_, err = r.send(a, "")
	wantCode(t, "enable on stale uac", err, connectorv1.ErrorCode_ERROR_CODE_TARGET_CHANGED)
	if got := r.attr(userDN, "userAccountControl"); got != uacNormal|uacDisable|uacNoExp {
		t.Fatalf("stale enable wrote: userAccountControl %d", got)
	}

	// A fresh plan enables, clearing ACCOUNTDISABLE and nothing else.
	_, a = r.planApply(en, id, "", false)
	resp, err = r.send(a, "")
	wantOutcome(t, "enable", resp, err, connectorv1.ApplyOutcome_APPLY_OUTCOME_APPLIED)
	if got := r.attr(userDN, "userAccountControl"); got != uacNormal|uacNoExp {
		t.Fatalf("userAccountControl %d after enable, want %d (only ACCOUNTDISABLE cleared)", got, uacNormal|uacNoExp)
	}
	resp, err = r.send(a, "")
	wantOutcome(t, "enable retry", resp, err, connectorv1.ApplyOutcome_APPLY_OUTCOME_ALREADY_APPLIED)

	// AC2 for disable: stale userAccountControl, then no write.
	_, a = r.planApply(dis, id, "", false)
	r.setUAC(userDN, uacNormal) // a second writer drops the no-expire bit
	_, err = r.send(a, "")
	wantCode(t, "disable on stale uac", err, connectorv1.ErrorCode_ERROR_CODE_TARGET_CHANGED)
	if got := r.attr(userDN, "userAccountControl"); got != uacNormal {
		t.Fatalf("stale disable wrote: userAccountControl %d", got)
	}
}

// CC-WK-24: unlock replaces lockoutTime with 0. The user is locked out by real bad passwords under a
// test-owned fine-grained policy (threshold 3), because the lab domain policy has no lockout.
func TestWindowsLabAccountUnlock(t *testing.T) {
	r := newWLRig(t)
	userDN, id, sam := r.newUser(goodPW1, r.newPSO("ul", 0, 1002))
	thr := 3 // the PSO's msDS-LockoutThreshold
	for i := 0; i < thr+1; i++ {
		if r.canBind(sam, "wrong-"+strconv.Itoa(i)) {
			t.Fatal("bad password bound")
		}
	}
	if r.attr(userDN, "lockoutTime") == 0 {
		t.Fatal("user is not locked out after bad passwords")
	}
	un := specOf(t, accountkind.KeyUnlock)
	pr, a := r.planApply(un, id, "", false)
	if pr.GetNoOp() {
		t.Fatal("plan of unlock on a locked user is a no-op")
	}
	resp, err := r.send(a, "")
	wantOutcome(t, "unlock", resp, err, connectorv1.ApplyOutcome_APPLY_OUTCOME_APPLIED)
	if got := r.attr(userDN, "lockoutTime"); got != 0 {
		t.Fatalf("lockoutTime %d after unlock, want 0", got)
	}
	if !r.canBind(sam, goodPW1) {
		t.Fatal("unlocked user cannot bind with the right password")
	}
	resp, err = r.send(a, "")
	wantOutcome(t, "unlock retry", resp, err, connectorv1.ApplyOutcome_APPLY_OUTCOME_ALREADY_APPLIED)
}

// CC-WK-19 and CC-WK-21 and AC3: reset over verified LDAPS with the policy-hints control.
func TestWindowsLabAccountResetPassword(t *testing.T) {
	r := newWLRig(t)
	rs := specOf(t, accountkind.KeyResetPassword)
	lax := r.newPSO("rs", 0, 1003)

	for _, mustChange := range []bool{false, true} {
		t.Run("mustChange="+strconv.FormatBool(mustChange), func(t *testing.T) {
			rr := *r
			rr.t = t
			userDN, id, sam := rr.newUser(goodPW1, lax)
			_, a := rr.planApply(rs, id, goodPW2, mustChange)
			resp, err := rr.send(a, goodPW2)
			wantOutcome(t, "reset", resp, err, connectorv1.ApplyOutcome_APPLY_OUTCOME_APPLIED)
			if !rr.canBind(sam, goodPW2) && !mustChange {
				t.Fatal("the new password does not work")
			}
			// Observed, not asserted: Windows keeps accepting the previous password for network logons
			// (including LDAP simple binds) for a grace period after a reset; the spec does not
			// require otherwise. The value is recorded in the lab run file.
			t.Logf("OBSERVED old password still binds right after reset: %v", rr.canBind(sam, goodPW1))
			pls := rr.attr(userDN, "pwdLastSet")
			switch {
			case pls == -1:
				t.Fatal("pwdLastSet is -1")
			case mustChange && pls != 0:
				t.Fatalf("pwdLastSet %d, want 0 with must-change", pls)
			case !mustChange && pls <= 0:
				t.Fatalf("pwdLastSet %d, want the current time", pls)
			}
			// CC-WK-21: the retry. The first write moved pwdLastSet and the USN, so the precondition
			// no longer holds: TARGET_CHANGED and no second write.
			before := rr.attr(userDN, "uSNChanged")
			_, err = rr.send(a, goodPW2)
			wantCode(t, "reset retry", err, connectorv1.ErrorCode_ERROR_CODE_TARGET_CHANGED)
			if after := rr.attr(userDN, "uSNChanged"); after != before {
				t.Fatalf("retried reset wrote: uSNChanged %d -> %d", before, after)
			}
		})
	}

	// AC3: a password that violates the domain policy (too short, no complexity).
	t.Run("policy violation", func(t *testing.T) {
		rr := *r
		rr.t = t
		userDN, id, sam := rr.newUser(goodPW1, lax)
		_, a := rr.planApply(rs, id, "a", false)
		_, err := rr.send(a, "a")
		ce := wantCode(t, "weak password", err, connectorv1.ErrorCode_ERROR_CODE_INVALID_ARGUMENT)
		if got := ce.GetRejectedInput().GetRuleId(); got != "PasswordPolicy" {
			t.Fatalf("rule %q, want PasswordPolicy (a policy error must not surface as SecretInvalid or a provider failure)", got)
		}
		if !rr.canBind(sam, goodPW1) {
			t.Fatal("the old password stopped working after a refused reset")
		}
		_ = userDN
	})
}

// CC-WK-19: the policy-hints control makes the DC enforce history and minimum age on a reset (an
// administrative set without it ignores both). Under a policy with a one-day minimum age, a reset
// right after the password was set is refused as PasswordPolicy and nothing changes; reusing the
// current password under the lax policy (history 24) is refused the same way.
func TestWindowsLabAccountResetEnforcesAgeAndHistory(t *testing.T) {
	r := newWLRig(t)
	rs := specOf(t, accountkind.KeyResetPassword)
	check := func(t *testing.T, what, pso, newPW string) {
		rr := *r
		rr.t = t
		userDN, id, sam := rr.newUser(goodPW1, pso)
		before := rr.attr(userDN, "uSNChanged")
		_, a := rr.planApply(rs, id, newPW, false)
		_, err := rr.send(a, newPW)
		ce := wantCode(t, what, err, connectorv1.ErrorCode_ERROR_CODE_INVALID_ARGUMENT)
		if got := ce.GetRejectedInput().GetRuleId(); got != "PasswordPolicy" {
			t.Fatalf("%s: rule %q, want PasswordPolicy", what, got)
		}
		if after := rr.attr(userDN, "uSNChanged"); after != before || !rr.canBind(sam, goodPW1) {
			t.Fatalf("%s: a refused reset changed the account (uSNChanged %d -> %d)", what, before, after)
		}
	}
	strict := r.newPSO("age", 1, 1004)
	lax := r.newPSO("hist", 0, 1005)
	t.Run("minimum age", func(t *testing.T) { check(t, "reset inside minimum age", strict, goodPW2) })
	t.Run("history", func(t *testing.T) { check(t, "reset to the current password", lax, goodPW1) })
}
