package conformance

import (
	"crypto/tls"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/go-ldap/ldap/v3"

	"github.com/skenzeriq/activediq/internal/connector/ad/adtest"
	"github.com/skenzeriq/activediq/internal/connector/provider"
	"github.com/skenzeriq/activediq/internal/directory/attr/guid"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
	"github.com/skenzeriq/activediq/internal/testlab"
)

// The lab's fixed names (ad-lab runbook §2). The service account is created per run and removed with it.
const (
	LabDomainDN = "DC=lab,DC=activediq,DC=test"
	labRealm    = "LAB.ACTIVEDIQ.TEST"
	labHost     = "dc1.lab.activediq.test"
	labAccount  = "svc-p3-conf"
	labConnID   = "p3-conformance"
)

// Lab is the running Samba lab as the cases see it: the connector's service identity, and the
// administrator's independent direct LDAP view that every expectation is checked against.
type Lab struct {
	Env   *testlab.Env
	Admin *ldap.Conn
	// ForestGUID is the objectGUID of the forest root head, read directly.
	ForestGUID guid.GUID

	keytab  string // keytab file, written once
	workDir string
	n       int
	mu      sync.Mutex
}

// LoadLab returns the lab, or fails tb with the `make lab-up` instruction: a conformance run never
// skips for a missing lab.
func LoadLab(tb testing.TB) *Lab {
	tb.Helper()
	env := testlab.Load(tb)
	admin, err := ldap.DialURL("ldaps://localhost:"+env.Port, ldap.DialWithTLSConfig(&tls.Config{RootCAs: env.Pool, ServerName: "localhost"}))
	if err != nil {
		tb.Fatalf("lab admin connection: %v", err)
	}
	tb.Cleanup(func() { _ = admin.Close() })
	if err := admin.Bind("Administrator@lab.activediq.test", env.Values["LAB_ADMIN_PASSWORD"]); err != nil {
		tb.Fatalf("lab admin bind: %v", err)
	}
	l := &Lab{Env: env, Admin: admin, workDir: tb.TempDir()}
	g, err := guid.FromBytes(l.Read(tb, LabDomainDN, "objectGUID").GetRawAttributeValue("objectGUID"))
	if err != nil {
		tb.Fatalf("forest root objectGUID: %v", err)
	}
	l.ForestGUID = g
	l.keytab = adtest.LabServiceKeytab(tb, env.Container, labAccount, labRealm, LabDomainDN, l.workDir)
	return l
}

// Read is a direct base-object read by the lab administrator.
func (l *Lab) Read(tb testing.TB, dn string, attrs ...string) *ldap.Entry {
	tb.Helper()
	r, err := l.Admin.Search(ldap.NewSearchRequest(dn, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", attrs, nil))
	if err != nil || len(r.Entries) != 1 {
		tb.Fatalf("direct read of %q: %v", dn, err)
	}
	return r.Entries[0]
}

// Identity is the directory identity the lab's forest root has.
func (l *Lab) Identity() *connectorv1.DirectoryIdentity {
	return &connectorv1.DirectoryIdentity{Identity: &connectorv1.DirectoryIdentity_AdForest{AdForest: &connectorv1.AdForestIdentity{
		ForestRootNcGuid: provider.GUIDToWire(l.ForestGUID)}}}
}

// ConnRef is the connection every case addresses.
func (l *Lab) ConnRef() *connectorv1.ConnectionRef {
	return &connectorv1.ConnectionRef{ConnectionId: labConnID, DirectoryIdentity: l.Identity()}
}

// Servers is the lab DC's LDAPS address.
func (l *Lab) Servers() []string { return []string{"localhost:" + l.Env.Port} }

// Endpoint is a fresh connector endpoint over servers: its own work directory, the shared keytab.
func (l *Lab) Endpoint(tb testing.TB, servers []string) Endpoint {
	tb.Helper()
	l.mu.Lock()
	l.n++
	dir := filepath.Join(l.workDir, fmt.Sprintf("ep%d", l.n))
	l.mu.Unlock()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		tb.Fatal(err)
	}
	return Endpoint{ConnectionID: labConnID, Servers: servers, ServerName: labHost, CAFile: l.Env.CAPath,
		Principal: labAccount, Realm: labRealm, KeytabFile: l.keytab,
		KDCs: []string{"localhost:" + l.Env.Values["LAB_KRB_PORT"]}, WorkDir: dir}
}
