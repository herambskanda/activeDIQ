//go:build lab

package ad

import (
	"context"
	"testing"

	"github.com/go-ldap/ldap/v3"

	"github.com/skenzeriq/activediq/internal/directory/attr/sid"
	"github.com/skenzeriq/activediq/internal/directory/dn"
	"github.com/skenzeriq/activediq/internal/directory/sd"
	"github.com/skenzeriq/activediq/internal/platform/secret"
)

// TestLabPSOSetListProof is LAB-PS-12 on Samba (T-1527 AC1): the connector identity is delegated List
// Contents on the Password Settings Container (lab/seed/post-start.sh), so ListProven is true; after an
// explicit deny ACE for that identity is written to the container, the DC still answers the search with
// zero entries and no error, and ListProven must be false with the reason list_not_granted. The
// container's original DACL is restored in cleanup. Samba proves the LDAP mechanics and the DACL
// evaluation; it does not prove Windows' default ACL on the container (LAB-PS-12 Windows run, W).
func TestLabPSOSetListProof(t *testing.T) {
	adm, cfg := labAdmin(t)
	env := labEnv(t)
	ctx := context.Background()
	svc := labSession(t)
	cfg.Credential = Credential{BindName: "Administrator@lab.activediq.test", Password: secret.FromBytes([]byte(env["LAB_ADMIN_PASSWORD"]))}
	as := labOpen(t, cfg)

	domain, err := dn.Parse(labBase, dn.Strict)
	if err != nil {
		t.Fatal(err)
	}
	const container = "CN=Password Settings Container,CN=System," + labBase
	svcDN := findOne(t, svc, "sAMAccountName", "svc-activediq").DN
	svcRef, err := dn.ParseObjectRef(svcDN)
	if err != nil {
		t.Fatal(err)
	}
	svcSID := adminSIDOf(t, adm, svcDN)
	admSID := adminSIDOf(t, adm, "CN=Administrator,CN=Users,"+labBase)
	dom, _ := admSID.DomainSID()
	da, _ := sid.Parse(dom.String() + "-512")

	before, err := svc.ReadPSOSet(ctx, domain, svcRef)
	if err != nil {
		t.Fatal(err)
	}
	if !before.ListProven {
		t.Fatalf("delegated identity: ListProven=false (%s), want true", before.Why)
	}

	cref := dn.DNRef(mustDN(t, container))
	g, orig, err := as.ReadDACL(ctx, cref)
	if err != nil {
		t.Fatal(err)
	}
	flags, err := NewSDFlags(SDDACL)
	if err != nil {
		t.Fatal(err)
	}
	origRaw := adminSDBytes(t, adm, container, flags)
	t.Cleanup(func() {
		req := ldap.NewModifyRequest(container, []ldap.Control{flags.control()})
		req.Replace("nTSecurityDescriptor", []string{string(origRaw)})
		if err := adm.Modify(req); err != nil {
			t.Errorf("restore container DACL: %v", err)
		}
	})
	w, _, err := sd.PlanDACL(orig, sd.ACEDiff{Add: []sd.NewACE{{Deny: true, Trustee: svcSID, Mask: sd.MaskListContents}}}, oneRight{},
		sd.ObjectCtx{ObjectGUID: g, Connector: sd.PrincipalFromSIDs(admSID, da)}, sd.PlanOpts{})
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if err := as.WriteDACL(ctx, cref, w, labReplaceSD); err != nil {
		t.Fatalf("write deny: %v", err)
	}

	after, err := svc.ReadPSOSet(ctx, domain, svcRef)
	if err != nil {
		t.Fatalf("a denied listing must not be an error: %v", err)
	}
	if after.ListProven || after.Why != PSOWhyNotGranted || after.Returned != 0 {
		t.Fatalf("denied identity: %+v, want ListProven=false why=%s returned=0", after, PSOWhyNotGranted)
	}
}

func adminSDBytes(t *testing.T, adm *ldap.Conn, d string, f SDFlags) []byte {
	t.Helper()
	res, err := adm.Search(ldap.NewSearchRequest(d, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)",
		[]string{"nTSecurityDescriptor"}, []ldap.Control{f.control()}))
	if err != nil || len(res.Entries) != 1 {
		t.Fatalf("read SD of %s: %v", d, err)
	}
	return res.Entries[0].GetRawAttributeValue("nTSecurityDescriptor")
}
