//go:build lab && windowslab

package write

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	adprov "github.com/skenzeriq/activediq/internal/connector/provider/ad"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/skenzeriq/activediq/internal/connector/ad"
	"github.com/skenzeriq/activediq/internal/connector/graph"
	"github.com/skenzeriq/activediq/internal/connector/graph/graphtest"
	"github.com/skenzeriq/activediq/internal/connector/tier0"
	"github.com/skenzeriq/activediq/internal/directory/ldapfilter"
	"github.com/skenzeriq/activediq/internal/platform/secret"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// T-1641: the W half of CC-WK-01, 03, 05, 09 and 10 (kinds 1-3) against the Windows lab DC (dc1), with
// the connector bound as the delegated svc-activediq account, not as an administrator. Run under the
// dc1 lock: `lab/windows/bin/with-dc1-lock -- go test -tags 'lab windowslab' ./internal/connector/write -run TestWKWin -v`.
// Environment as the other Windows lab tests: WIN_LAB_ENV, WIN_LAB_CA, WIN_LAB_DC_ADDR, WIN_LAB_TLS_NAME.

const (
	winDom     = "DC=win,DC=activediq,DC=test"
	winManaged = "OU=Managed," + winDom
	winUPN     = "@win.activediq.test"
)

func winEnvFile(t *testing.T) map[string]string {
	t.Helper()
	p := os.Getenv("WIN_LAB_ENV")
	if p == "" {
		p = filepath.Join("..", "..", "..", "lab", "windows", ".win-lab.env")
	}
	f, err := os.Open(p)
	if err != nil {
		t.Fatalf("windows lab env missing: %v", err)
	}
	defer f.Close()
	env := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if k, v, ok := strings.Cut(strings.TrimSpace(sc.Text()), "="); ok && !strings.HasPrefix(k, "#") {
			env[k] = strings.Trim(v, `"'`)
		}
	}
	if env["WIN_LAB_DC_ADDR"] == "" {
		t.Fatal("WIN_LAB_DC_ADDR is not set in the lab env file")
	}
	return env
}

// newWKWinRig is newWKRig for dc1. admin is the Administrator bind used only to seed and clean up.
func newWKWinRig(t *testing.T) *wkRig {
	t.Helper()
	env := winEnvFile(t)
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
	addr := env["WIN_LAB_DC_ADDR"]
	ctx, cancel := context.WithTimeout(context.Background(), 240*time.Second)
	defer cancel()
	schema := ad.DefaultSchema().With(
		ldapfilter.AttrInfo{Name: "manager", Syntax: ldapfilter.SynDN},
		ldapfilter.AttrInfo{Name: "directReports", Syntax: ldapfilter.SynDN, Constructed: true},
		ldapfilter.AttrInfo{Name: "title", Syntax: ldapfilter.SynString},
		ldapfilter.AttrInfo{Name: "telephoneNumber", Syntax: ldapfilter.SynString},
		ldapfilter.AttrInfo{Name: "otherTelephone", Syntax: ldapfilter.SynString},
		ldapfilter.AttrInfo{Name: "mail", Syntax: ldapfilter.SynString},
	)
	sess, err := ad.Open(ctx, ad.Config{
		Servers: []string{addr + ":636"}, ServerName: tlsName, RootCAs: pool, PageSize: 500, Schema: schema,
		Credential: ad.Credential{BindName: "svc-activediq" + winUPN, Password: secret.FromBytes([]byte(env["WIN_LAB_SVC_PASSWORD"]))},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sess.Close() })
	admin, err := ldap.DialURL("ldaps://"+addr+":636", ldap.DialWithTLSConfig(&tls.Config{RootCAs: pool, ServerName: tlsName}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.Close() })
	if err := admin.Bind("Administrator"+winUPN, env["WIN_LAB_ADMIN_PASSWORD"]); err != nil {
		t.Fatal(err)
	}

	const gA = "77777777-7777-7777-7777-000000000100"
	cred := graphtest.NewCredential(t)
	srv := graphtest.New(t, &graphtest.Tenant{
		TenantID: "11111111-1111-1111-1111-111111111111", ClientID: "22222222-2222-2222-2222-222222222222",
		SPID: "33333333-3333-3333-3333-333333333333", AppObjectID: "44444444-4444-4444-4444-444444444444",
		ServicePrincipals: map[string]graph.ServicePrincipal{"33333333-3333-3333-3333-333333333333": {ID: "33333333-3333-3333-3333-333333333333", AppID: "22222222-2222-2222-2222-222222222222"},
			"55555555-5555-5555-5555-555555555555": {ID: "55555555-5555-5555-5555-555555555555", AppID: "00000003-0000-0000-c000-000000000000"}},
		Groups: []graph.Group{{ID: gA}}, Members: map[string][]graph.DirectoryObject{},
	}, cred)
	gc, err := graph.New(srv.Config(cred))
	if err != nil {
		t.Fatal(err)
	}
	set, err := tier0.New(gc).Snapshot(ctx, tier0.Designation{ID: gA, Kind: tier0.KindGroup})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	run := passRun(nil)
	run.CompletedAt = now
	book, _ := NewGateBook(&memBaseline{}, time.Now)
	book.Complete(connID, run)
	prov := adprov.NewADProvider(sess, nil, adIdentity(), &memPins{})
	prov.Dynamic = set
	dc, err := prov.BoundDC(ctx)
	if err != nil {
		t.Fatal(err)
	}
	h, err := New(prov, book, WithRecorder(&memRecorder{}))
	if err != nil {
		t.Fatal(err)
	}
	r := &wkRig{schema: schema, guard: set, t: t, h: h, sess: sess, admin: admin, dc: dc, env: env, pool: pool, port: "636", now: now}
	// The scratch OU lives under OU=Managed, where the lab DACL delegates svc-activediq (dc.ps1).
	r.ou = fmt.Sprintf("OU=wkwin%d,%s", time.Now().UnixNano()%1_000_000_000, winManaged)
	r.adminAdd(r.ou, "organizationalUnit", nil)
	r.ouID = r.guidOf(r.ou)
	t.Cleanup(func() { r.deleteTree(r.ou) })
	r.delegateContact()
	return r
}

// delegateContact gives svc-activediq Create/Delete Child of class contact on the scratch OU. The lab's
// delegation (guest/dc.ps1) covers user, group, computer and organizationalUnit only, so without this
// the contact half of CC-WK-01 fails INSUFFICIENT_RIGHTS for a lab reason, not a product one.
func (r *wkRig) delegateContact() {
	r.t.Helper()
	one := func(base, filter, attr string) []byte {
		res, err := r.admin.Search(ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 1, 0, false, filter, []string{attr}, nil))
		if err != nil || len(res.Entries) != 1 {
			r.t.Fatalf("read %s of %s: %v", attr, filter, err)
		}
		return res.Entries[0].GetRawAttributeValue(attr)
	}
	sid := one(winDom, "(sAMAccountName=svc-activediq)", "objectSid")
	contact := one("CN=Schema,CN=Configuration,"+winDom, "(&(objectClass=classSchema)(cn=Contact))", "schemaIDGUID")
	ace := []byte{5, 0, byte(8 + 4 + 16 + len(sid)), 0, 3, 0, 0, 0, 1, 0, 0, 0}
	ace = append(append(ace, contact...), sid...)
	// Append to the OU's existing DACL: replacing it would drop the default explicit ACEs and the
	// connector's own Tier-0 classification would then rightly see an unusual descriptor.
	sd := r.sdOf(r.ou)
	off := int(binary.LittleEndian.Uint32(sd[16:20]))
	aclSize := int(binary.LittleEndian.Uint16(sd[off+2 : off+4]))
	count := binary.LittleEndian.Uint16(sd[off+4 : off+6])
	out := append([]byte{}, sd[:off+aclSize]...)
	out[off] = 4 // revision 4: object ACEs
	binary.LittleEndian.PutUint16(out[off+2:], uint16(aclSize+len(ace)))
	binary.LittleEndian.PutUint16(out[off+4:], count+1)
	out = append(out, ace...)
	sd = out
	mod := ldap.NewModifyRequest(r.ou, []ldap.Control{daclOnly})
	mod.Replace("nTSecurityDescriptor", []string{string(sd)})
	if err := r.admin.Modify(mod); err != nil {
		r.t.Fatalf("delegate contact: %v", err)
	}
}

// CC-WK-01 (W): every class, as the delegated account; objectClass, groupType, userAccountControl.
func TestWKWinCreate(t *testing.T) {
	r := newWKWinRig(t)
	sam := func(n string) *connectorv1.AttributeEdit { return ed(opSet, "sAMAccountName", n) }
	type tc struct {
		name, class string
		oc          *connectorv1.ObjectCreate
		attr, want  string
	}
	cases := []tc{
		{"Jane, \"Q\" Doé", "user", &connectorv1.ObjectCreate{ObjectClass: ctUser, Initial: []*connectorv1.AttributeEdit{sam("wkwjane"), ed(opSet, "description", "d1")}}, "userAccountControl", "514"},
		{"g-global-sec", "group", &connectorv1.ObjectCreate{ObjectClass: ctGroup, GroupScope: connectorv1.GroupScope_GROUP_SCOPE_GLOBAL, GroupIsSecurity: true, Initial: []*connectorv1.AttributeEdit{sam("wkwgg")}}, "groupType", "-2147483646"},
		{"g-universal-dist", "group", &connectorv1.ObjectCreate{ObjectClass: ctGroup, GroupScope: connectorv1.GroupScope_GROUP_SCOPE_UNIVERSAL, Initial: []*connectorv1.AttributeEdit{sam("wkwgu")}}, "groupType", "8"},
		{"g-dl-sec", "group", &connectorv1.ObjectCreate{ObjectClass: ctGroup, GroupScope: connectorv1.GroupScope_GROUP_SCOPE_DOMAIN_LOCAL, GroupIsSecurity: true, Initial: []*connectorv1.AttributeEdit{sam("wkwgdl")}}, "groupType", "-2147483644"},
		{"WKWPC1", "computer", &connectorv1.ObjectCreate{ObjectClass: ctComputer, Initial: []*connectorv1.AttributeEdit{sam("WKWPC1$")}}, "userAccountControl", "4098"},
		{"WKWPC2", "computer", &connectorv1.ObjectCreate{ObjectClass: ctComputer, AccountEnabled: true, Initial: []*connectorv1.AttributeEdit{sam("WKWPC2$")}}, "userAccountControl", "4096"},
		{"wkw contact", "contact", &connectorv1.ObjectCreate{ObjectClass: ctContact}, "", ""},
		{"wkwou", "organizationalUnit", &connectorv1.ObjectCreate{ObjectClass: ctOU}, "", ""},
	}
	for _, c := range cases {
		c.oc.RdnValue = c.name
		t.Run(c.name, func(t *testing.T) {
			p := r.planReq(connectorv1.WriteKind_WRITE_KIND_OBJECT_CREATE, r.ouID, createChange(c.oc))
			pr, err := r.plan(p)
			if err != nil {
				t.Fatalf("plan: %v (%v)", err, connErr(t, err))
			}
			a := r.applyFrom(p, pr, nil)
			resp, err := r.apply(a)
			if err != nil {
				t.Fatalf("apply: %v (%v)", err, connErr(t, err))
			}
			if resp.GetOutcome() != connectorv1.ApplyOutcome_APPLY_OUTCOME_APPLIED || resp.GetReadBack().GetObjectGuid() == nil {
				t.Fatalf("outcome %v read_back %v", resp.GetOutcome(), resp.GetReadBack())
			}
			prefix := "CN="
			if c.class == "organizationalUnit" {
				prefix = "OU="
			}
			e := r.entry(prefix+ldap.EscapeDN(c.name)+","+r.ou, "objectClass", "groupType", "userAccountControl", "description", "sAMAccountName")
			if got := e.GetAttributeValues("objectClass"); got[len(got)-1] != ldapClass[c.oc.ObjectClass] {
				t.Errorf("objectClass %v", got)
			}
			if c.attr != "" && e.GetAttributeValue(c.attr) != c.want {
				t.Errorf("%s = %q, want %s", c.attr, e.GetAttributeValue(c.attr), c.want)
			}
			again, err := r.apply(a)
			if err != nil || again.GetOutcome() != connectorv1.ApplyOutcome_APPLY_OUTCOME_ALREADY_APPLIED {
				t.Fatalf("retry: %v %v", again.GetOutcome(), err)
			}
			_, err = r.plan(p)
			wantRule(t, "plan over an existing object", err, "NameInUse")
		})
	}
}

// CC-WK-03 (W): password handling; the created user logs on to the Windows DC; the canary stays out of
// responses and events. The non-TLS half (TRANSPORT_SECURITY) is not reachable here: dc1 is LDAPS-only
// for the connector and the handler is covered by the unit test of that refusal.
func TestWKWinCreateUserPassword(t *testing.T) {
	r := newWKWinRig(t)
	const canary = "Wk-Canary-9f3!Qz81"
	mk := func(name string, enabled, secretFlag bool) *connectorv1.WriteChange {
		return createChange(&connectorv1.ObjectCreate{ObjectClass: ctUser, RdnValue: name, AccountEnabled: enabled, HasSecretInput: secretFlag,
			Initial: []*connectorv1.AttributeEdit{ed(opSet, "sAMAccountName", name)}})
	}
	create := connectorv1.WriteKind_WRITE_KIND_OBJECT_CREATE
	_, err := r.plan(r.planReq(create, r.ouID, mk("wkwenabled0", true, false)))
	wantRule(t, "enabled without password", err, "EnabledNeedsPassword")
	p := r.planReq(create, r.ouID, mk("wkwmismatch", false, true))
	pr, err := r.plan(p)
	if err != nil {
		t.Fatal(err)
	}
	_, err = r.apply(r.applyFrom(p, pr, nil))
	wantRule(t, "flag without value", err, "SecretInputMismatch")
	p = r.planReq(create, r.ouID, mk("wkwmismatch2", false, false))
	pr, _ = r.plan(p)
	_, err = r.apply(r.applyFrom(p, pr, []byte(canary)))
	wantRule(t, "value without flag", err, "SecretInputMismatch")
	if r.exists("CN=wkwmismatch,"+r.ou) || r.exists("CN=wkwmismatch2,"+r.ou) {
		t.Fatal("a mismatched create wrote an object")
	}
	if _, err := r.planApply(create, r.ouID, mk("wkwdisabled0", false, false)); err != nil {
		t.Fatalf("disabled without password: %v (%v)", err, connErr(t, err))
	}
	if uac := r.entry("CN=wkwdisabled0,"+r.ou, "userAccountControl").GetAttributeValue("userAccountControl"); uac != "514" {
		t.Fatalf("disabled user uac %s", uac)
	}
	p = r.planReq(create, r.ouID, mk("wkwenabled1", true, true))
	pr, err = r.plan(p)
	if err != nil {
		t.Fatal(err)
	}
	a := r.applyFrom(p, pr, []byte(canary))
	rec := r.h.rec.(*memRecorder)
	resp, err := r.apply(a)
	if err != nil {
		t.Fatalf("enabled with password: %v (%v)", err, connErr(t, err))
	}
	var logs strings.Builder
	for _, ev := range rec.ev {
		logs.WriteString(fmt.Sprintf("%+v", ev))
	}
	logs.WriteString(fmt.Sprintf("%v", resp))
	if strings.Contains(logs.String(), canary) {
		t.Fatal("the password canary appears in a response or event")
	}
	if uac := r.entry("CN=wkwenabled1,"+r.ou, "userAccountControl").GetAttributeValue("userAccountControl"); uac != "512" {
		t.Fatalf("uac %s", uac)
	}
	c, err := ldap.DialURL("ldaps://"+r.env["WIN_LAB_DC_ADDR"]+":636", ldap.DialWithTLSConfig(&tls.Config{RootCAs: r.pool, ServerName: "dc1.win.activediq.test"}))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Bind("wkwenabled1"+winUPN, canary); err != nil {
		t.Fatalf("the created user cannot log on: %v", err)
	}
}

// CC-WK-05 (W): SET, CLEAR, ADD_VALUE, REMOVE_VALUE on single- and multi-valued attributes.
func TestWKWinUpdate(t *testing.T) {
	r := newWKWinRig(t)
	r.adminAdd("CN=wkwupd,"+r.ou, "user", map[string][]string{"sAMAccountName": {"wkwupd"}, "description": {"old"}, "otherTelephone": {"1", "2"}})
	id := r.guidOf("CN=wkwupd," + r.ou)
	upd := connectorv1.WriteKind_WRITE_KIND_OBJECT_UPDATE
	if _, err := r.planApply(upd, id, updateChange(ed(opSet, "description", "new"), ed(opAdd, "otherTelephone", "3"))); err != nil {
		t.Fatalf("set/add: %v (%v)", err, connErr(t, err))
	}
	if _, err := r.planApply(upd, id, updateChange(ed(opRemove, "otherTelephone", "1"))); err != nil {
		t.Fatalf("remove: %v (%v)", err, connErr(t, err))
	}
	e := r.entry("CN=wkwupd,"+r.ou, "description", "otherTelephone")
	if e.GetAttributeValue("description") != "new" || len(e.GetAttributeValues("otherTelephone")) != 2 {
		t.Fatalf("after: %v %v", e.GetAttributeValue("description"), e.GetAttributeValues("otherTelephone"))
	}
	if _, err := r.planApply(upd, id, updateChange(ed(opClear, "description"))); err != nil {
		t.Fatalf("clear: %v (%v)", err, connErr(t, err))
	}
	if v := r.entry("CN=wkwupd,"+r.ou, "description").GetAttributeValues("description"); len(v) != 0 {
		t.Fatalf("clear left %v", v)
	}
	// stale precondition: a second writer between Plan and Apply is TARGET_CHANGED and survives
	p := r.planReq(upd, id, updateChange(ed(opSet, "description", "mine")))
	pr, err := r.plan(p)
	if err != nil {
		t.Fatal(err)
	}
	mod := ldap.NewModifyRequest("CN=wkwupd,"+r.ou, nil)
	mod.Replace("description", []string{"theirs"})
	if err := r.admin.Modify(mod); err != nil {
		t.Fatal(err)
	}
	_, err = r.apply(r.applyFrom(p, pr, nil))
	wantCode(t, "second writer", err, connectorv1.ErrorCode_ERROR_CODE_TARGET_CHANGED)
	if v := r.entry("CN=wkwupd,"+r.ou, "description").GetAttributeValue("description"); v != "theirs" {
		t.Fatalf("the second writer's value did not survive: %q", v)
	}
}

// CC-WK-09 (W): a leaf, a non-leaf OU, and an object protected from accidental deletion.
func TestWKWinDelete(t *testing.T) {
	r := newWKWinRig(t)
	del := connectorv1.WriteKind_WRITE_KIND_OBJECT_DELETE
	r.adminAdd("CN=wkwleaf,"+r.ou, "user", map[string][]string{"sAMAccountName": {"wkwleaf"}})
	id := r.guidOf("CN=wkwleaf," + r.ou)
	resp, err := r.planApply(del, id, deleteChange())
	if err != nil || resp.GetOutcome() != connectorv1.ApplyOutcome_APPLY_OUTCOME_APPLIED {
		t.Fatalf("delete leaf: %v %v (%v)", resp.GetOutcome(), err, connErr(t, err))
	}
	if r.exists("CN=wkwleaf," + r.ou) {
		t.Fatal("the leaf is still there")
	}
	r.adminAdd("OU=wkwparent,"+r.ou, "organizationalUnit", nil)
	r.adminAdd("CN=wkwchild,OU=wkwparent,"+r.ou, "group", map[string][]string{"sAMAccountName": {"wkwchild"}})
	pid := r.guidOf("OU=wkwparent," + r.ou)
	_, err = r.planApply(del, pid, deleteChange())
	wantRule(t, "non-leaf", err, "NotLeaf")
	if !r.exists("OU=wkwparent," + r.ou) {
		t.Fatal("a non-leaf OU was deleted")
	}
	// Protected from accidental deletion: Deny Delete and Delete Subtree to Everyone (S-1-1-0), set as the
	// ADUC checkbox does. The DACL must be byte-identical after the refused delete.
	// ADUC and Set-ADObject -ProtectedFromAccidentalDeletion add two denies to Everyone: Delete and
	// DeleteTree on the object, and DeleteChild on its parent (measured on dc1, T-1641). The parent half
	// matters: with only the object deny, a delegate holding DeleteChild on the parent still deletes it.
	r.adminAdd("OU=wkwprotparent,"+r.ou, "organizationalUnit", nil)
	pdn := "OU=wkwprotparent," + r.ou
	r.adminAdd("CN=wkwprot,"+pdn, "group", map[string][]string{"sAMAccountName": {"wkwprot"}})
	prot := "CN=wkwprot," + pdn
	r.denyToEveryone(prot, 0x10040)
	r.denyToEveryone(pdn, 0x2)
	before, beforeParent := r.sdOf(prot), r.sdOf(pdn)
	gid := r.guidOf(prot)
	_, err = r.planApply(del, gid, deleteChange())
	wantCode(t, "protected from deletion", err, connectorv1.ErrorCode_ERROR_CODE_INSUFFICIENT_RIGHTS)
	if !r.exists(prot) {
		t.Fatal("a protected object was deleted")
	}
	if after := r.sdOf(prot); string(after) != string(before) {
		t.Fatal("the DACL of the object changed after a refused delete")
	}
	if after := r.sdOf(pdn); string(after) != string(beforeParent) {
		t.Fatal("the DACL of the parent changed after a refused delete")
	}
}

// CC-WK-10 (W), the side that needs no lab change: the connector's account has no List Contents on
// CN=Deleted Objects (the default; connector-contract §8.10.5 "Delete retry needs Deleted Objects
// rights"), so the retry of a delete that succeeded cannot be recognised and is refused fail-closed:
// TIER0_REFUSED at the live re-read, never a second delete, never a false success. The ALREADY_APPLIED
// side needs that grant on dc1 and is carried by the follow-up named in the run note.
func TestWKWinDeleteRetryWithoutDeletedObjectsRights(t *testing.T) {
	r := newWKWinRig(t)
	del := connectorv1.WriteKind_WRITE_KIND_OBJECT_DELETE
	r.adminAdd("CN=wkwleaf2,"+r.ou, "user", map[string][]string{"sAMAccountName": {"wkwleaf2"}})
	id := r.guidOf("CN=wkwleaf2," + r.ou)
	p := r.planReq(del, id, deleteChange())
	pr, err := r.plan(p)
	if err != nil {
		t.Fatal(err)
	}
	a := r.applyFrom(p, pr, nil)
	if resp, err := r.apply(a); err != nil || resp.GetOutcome() != connectorv1.ApplyOutcome_APPLY_OUTCOME_APPLIED {
		t.Fatalf("delete: %v %v (%v)", resp.GetOutcome(), err, connErr(t, err))
	}
	resp, err := r.apply(a)
	if err == nil {
		t.Fatalf("retry succeeded without Deleted Objects rights: %v", resp.GetOutcome())
	}
	ce := wantCode(t, "retry without Deleted Objects rights", err, connectorv1.ErrorCode_ERROR_CODE_TIER0_REFUSED)
	if ce.GetTier0Refused().GetStage() != connectorv1.Tier0RefusalStage_TIER0_REFUSAL_STAGE_LIVE_REREAD {
		t.Fatalf("refusal stage %v", ce.GetTier0Refused().GetStage())
	}
	if r.exists("CN=wkwleaf2," + r.ou) {
		t.Fatal("the object is back")
	}
}

var daclOnly = &ldap.ControlString{ControlType: "1.2.840.113556.1.4.801", Criticality: true, ControlValue: "\x30\x03\x02\x01\x04"}

// everyoneDACL is a self-relative SD holding only a DACL with one ACE for Everyone (S-1-1-0).
func everyoneDACL(aceType byte, mask uint32) []byte {
	sid := []byte{1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0}
	ace := append([]byte{aceType, 0, 20, 0, byte(mask), byte(mask >> 8), byte(mask >> 16), byte(mask >> 24)}, sid...)
	acl := append([]byte{2, 0, byte(8 + len(ace)), 0, 1, 0, 0, 0}, ace...)
	hdr := []byte{1, 0, 0x04, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 20, 0, 0, 0}
	return append(hdr, acl...)
}

// denyToEveryone writes a DACL holding one Deny ACE for Everyone with the mask; a cleanup re-opens it
// so the admin can remove the scratch tree.
func (r *wkRig) denyToEveryone(dnText string, mask uint32) {
	r.t.Helper()
	mod := ldap.NewModifyRequest(dnText, []ldap.Control{daclOnly})
	mod.Replace("nTSecurityDescriptor", []string{string(everyoneDACL(1, mask))})
	if err := r.admin.Modify(mod); err != nil {
		r.t.Fatalf("protect %s: %v", dnText, err)
	}
	r.t.Cleanup(func() {
		m := ldap.NewModifyRequest(dnText, []ldap.Control{daclOnly})
		m.Replace("nTSecurityDescriptor", []string{string(everyoneDACL(0, 0x10000000))})
		_ = r.admin.Modify(m)
	})
}

func (r *wkRig) sdOf(dnText string) []byte {
	r.t.Helper()
	res, err := r.admin.Search(ldap.NewSearchRequest(dnText, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", []string{"nTSecurityDescriptor"}, []ldap.Control{daclOnly}))
	if err != nil || len(res.Entries) != 1 {
		r.t.Fatalf("read DACL of %s: %v", dnText, err)
	}
	return res.Entries[0].GetRawAttributeValue("nTSecurityDescriptor")
}
