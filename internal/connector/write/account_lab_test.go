//go:build lab

package write

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/skenzeriq/activediq/internal/connector/ad"
	"github.com/skenzeriq/activediq/internal/connector/tier0"
	"github.com/skenzeriq/activediq/internal/directory/dn"
	"github.com/skenzeriq/activediq/internal/platform/secret"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// CC-WK-24..27 on Samba (T-1625): `make lab-up && go test -tags lab ./internal/connector/write -run TestLabAccount`.
// Samba proves the LDAP shapes: replace lockoutTime 0, delete-old + add-new userAccountControl, the
// class matrix, the second-writer compare-and-set, the retry. A real lockout (bad passwords), the
// Windows acceptance of delete-old + add-0 for lockoutTime and the connector-identity Tier-0 case are
// Windows-lab rows (CC-WK-24 W, 26 W) and are not proved here.
func TestLabAccountKinds(t *testing.T) {
	env := labEnv(t)
	pem, err := os.ReadFile(filepath.Join("..", "..", "..", "lab", ".lab-ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem)
	port := env["LAB_LDAPS_PORT"]
	if port == "" {
		port = "636"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 240*time.Second)
	defer cancel()
	// The connector binds as an identity that may write these attributes: the lab Administrator.
	sess, err := ad.Open(ctx, ad.Config{Servers: []string{"localhost:" + port}, RootCAs: pool, PageSize: 500,
		Credential: ad.Credential{BindName: "Administrator@lab.activediq.test", Password: secret.FromBytes([]byte(env["LAB_ADMIN_PASSWORD"]))}})
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	admin, err := ldap.DialURL("ldaps://localhost:"+port, ldap.DialWithTLSConfig(&tls.Config{RootCAs: pool, ServerName: "localhost"}))
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	if err := admin.Bind("Administrator@lab.activediq.test", env["LAB_ADMIN_PASSWORD"]); err != nil {
		t.Fatal(err)
	}

	suffix := time.Now().UnixNano() % 1_000_000
	mkObj := func(cn string, classes []string, attrs map[string][]string) (string, guidT) {
		d := "CN=" + cn + ",CN=Users," + labDom
		req := ldap.NewAddRequest(d, nil)
		req.Attribute("objectClass", classes)
		for k, v := range attrs {
			req.Attribute(k, v)
		}
		if err := admin.Add(req); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = admin.Del(ldap.NewDelRequest(d, nil)) })
		ref, err := dn.ParseObjectRef(d)
		if err != nil {
			t.Fatal(err)
		}
		e, err := tier0.SessionDirectory{S: sess}.Get(ctx, ref, []string{"objectGUID"})
		if err != nil {
			t.Fatal(err)
		}
		g, err := e.GUID()
		if err != nil {
			t.Fatal(err)
		}
		return d, g
	}
	user := fmt.Sprintf("t1625u-%d", suffix)
	// 546 = NORMAL_ACCOUNT | PASSWD_NOTREQD | ACCOUNTDISABLE: a disabled user that needs no password.
	userDN, userID := mkObj(user, []string{"top", "person", "organizationalPerson", "user"},
		map[string][]string{"sAMAccountName": {user}, "userAccountControl": {"546"}})
	comp := fmt.Sprintf("t1625c-%d", suffix)
	compDN, compID := mkObj(comp, []string{"top", "person", "organizationalPerson", "user", "computer"},
		map[string][]string{"sAMAccountName": {comp + "$"}, "userAccountControl": {"4098"}})
	grp := fmt.Sprintf("t1625g-%d", suffix)
	_, grpID := mkObj(grp, []string{"top", "group"}, map[string][]string{"sAMAccountName": {grp}})

	prov := NewADProvider(sess, nil, adIdentity(), &memPins{})
	prov.Dynamic = &tier0.Set{} // no dynamic group in the lab: the property guard allows a well-formed write
	dc, err := prov.BoundDC(ctx)
	if err != nil {
		t.Fatal(err)
	}
	run := passRun(nil)
	run.CompletedAt = time.Now()
	book, _ := NewGateBook(&memBaseline{}, time.Now)
	book.Complete(connID, run)
	h, err := New(prov, book, WithRecorder(&memRecorder{}))
	if err != nil {
		t.Fatal(err)
	}
	nc := mk(71)
	ctx0 := func(id guidT) *connectorv1.Tier0Context {
		return &connectorv1.Tier0Context{Tier0Revision: 1, Statements: []*connectorv1.CorrelationStatement{noLink(id, time.Now())}}
	}
	plan := func(k connectorv1.WriteKind, id guidT) (*connectorv1.PlanResponse, error) {
		r := planReq(id, ctx0(id))
		r.Dc = &connectorv1.DcSelection{PinnedDsaGuid: dc.GetDsaGuid()}
		r.Kind, r.Change = k, changeOf(k)
		return h.Plan(ctx, r)
	}
	apply := func(k connectorv1.WriteKind, id guidT, pre *connectorv1.TargetPrecondition) (*connectorv1.ApplyResponse, error) {
		r := applyReq(id, ctx0(id))
		r.Target.NcGuid = toWire(nc)
		r.Kind, r.Change, r.Precondition = k, changeOf(k), pre
		r.PlanDigest = clientDigest(k, id, nc)
		return h.Apply(ctx, r)
	}
	run2 := func(k connectorv1.WriteKind, id guidT) *connectorv1.ApplyResponse {
		t.Helper()
		p, err := plan(k, id)
		if err != nil {
			t.Fatalf("plan: %v", err)
		}
		a, err := apply(k, id, p.GetPrecondition())
		if err != nil {
			t.Fatalf("apply: %v", err)
		}
		return a
	}
	read := func(d, attr string) string {
		r, err := admin.Search(ldap.NewSearchRequest(d, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", []string{attr}, nil))
		if err != nil || len(r.Entries) != 1 {
			t.Fatalf("read %s: %v", attr, err)
		}
		return r.Entries[0].GetAttributeValue(attr)
	}
	enable, disable, unlock := connectorv1.WriteKind_WRITE_KIND_ACCOUNT_ENABLE, connectorv1.WriteKind_WRITE_KIND_ACCOUNT_DISABLE, connectorv1.WriteKind_WRITE_KIND_USER_UNLOCK

	t.Run("CC-WK-26 enable user and computer", func(t *testing.T) {
		if a := run2(enable, userID); a.GetOutcome() != connectorv1.ApplyOutcome_APPLY_OUTCOME_APPLIED || read(userDN, "userAccountControl") != "544" {
			t.Fatalf("user: %s uac %s", a.GetOutcome(), read(userDN, "userAccountControl"))
		}
		if a := run2(enable, compID); a.GetOutcome() != connectorv1.ApplyOutcome_APPLY_OUTCOME_APPLIED || read(compDN, "userAccountControl") != "4096" {
			t.Fatalf("computer: %s uac %s", a.GetOutcome(), read(compDN, "userAccountControl"))
		}
	})
	t.Run("CC-WK-26 second writer changes another bit", func(t *testing.T) {
		p, err := plan(disable, userID)
		if err != nil {
			t.Fatal(err)
		}
		m := ldap.NewModifyRequest(userDN, nil)
		m.Replace("userAccountControl", []string{fmt.Sprint(544 | 0x10000)}) // DONT_EXPIRE_PASSWORD
		if err := admin.Modify(m); err != nil {
			t.Fatal(err)
		}
		_, err = apply(disable, userID, p.GetPrecondition())
		wantCode(t, err, connectorv1.ErrorCode_ERROR_CODE_TARGET_CHANGED, "")
		if got := read(userDN, "userAccountControl"); got != fmt.Sprint(544|0x10000) {
			t.Fatalf("second writer's bits lost: %s", got)
		}
	})
	t.Run("CC-WK-27 disable keeps other bits, retry is ALREADY_APPLIED", func(t *testing.T) {
		p, err := plan(disable, userID)
		if err != nil {
			t.Fatal(err)
		}
		a, err := apply(disable, userID, p.GetPrecondition())
		if err != nil || a.GetOutcome() != connectorv1.ApplyOutcome_APPLY_OUTCOME_APPLIED || read(userDN, "userAccountControl") != fmt.Sprint(546|0x10000) {
			t.Fatalf("%v %s uac %s", err, a.GetOutcome(), read(userDN, "userAccountControl"))
		}
		a, err = apply(disable, userID, p.GetPrecondition())
		if err != nil || a.GetOutcome() != connectorv1.ApplyOutcome_APPLY_OUTCOME_ALREADY_APPLIED {
			t.Fatalf("retry: %v %v", err, a.GetOutcome())
		}
		if a := run2(disable, compID); a.GetOutcome() != connectorv1.ApplyOutcome_APPLY_OUTCOME_APPLIED || read(compDN, "userAccountControl") != "4098" {
			t.Fatalf("computer: uac %s", read(compDN, "userAccountControl"))
		}
	})
	t.Run("CC-WK-26 group is ClassNotAllowed", func(t *testing.T) {
		for _, k := range []connectorv1.WriteKind{enable, disable, unlock} {
			_, err := plan(k, grpID)
			wantCode(t, err, connectorv1.ErrorCode_ERROR_CODE_INVALID_ARGUMENT, "ClassNotAllowed")
		}
	})
	t.Run("CC-WK-24/25 unlock", func(t *testing.T) {
		_, err := plan(unlock, compID)
		wantCode(t, err, connectorv1.ErrorCode_ERROR_CODE_INVALID_ARGUMENT, "ClassNotAllowed")
		// An administrator sets lockoutTime the way the DC would after bad passwords; Samba accepts the write.
		m := ldap.NewModifyRequest(userDN, nil)
		m.Replace("lockoutTime", []string{"133500000000000000"})
		if err := admin.Modify(m); err != nil {
			t.Skipf("this DC does not accept an administrative lockoutTime write: %v", err)
		}
		if a := run2(unlock, userID); a.GetOutcome() != connectorv1.ApplyOutcome_APPLY_OUTCOME_APPLIED || read(userDN, "lockoutTime") != "0" {
			t.Fatalf("lockoutTime %q", read(userDN, "lockoutTime"))
		}
		p, err := plan(unlock, userID)
		if err != nil || !p.GetNoOp() {
			t.Fatalf("unlocked user: noop=%v err=%v", p.GetNoOp(), err)
		}
	})
}
