//go:build lab

package read_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/skenzeriq/activediq/internal/connector/ad"
	"github.com/skenzeriq/activediq/internal/connector/provider"
	adprov "github.com/skenzeriq/activediq/internal/connector/provider/ad"
	"github.com/skenzeriq/activediq/internal/connector/read"
	"github.com/skenzeriq/activediq/internal/connector/write"
	"github.com/skenzeriq/activediq/internal/directory/attr/guid"
	"github.com/skenzeriq/activediq/internal/platform/secret"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// T-2481: CC-DESC-01..07 of connector-contract §9.1 on the Samba lab, each checked against an
// independent direct read by the lab administrator. CC-DESC-08 (2dc) and CC-DESC-09 (Windows) are
// not provable here.
func TestLabDescribeSections(t *testing.T) {
	env := labEnv(t)
	pem, err := os.ReadFile(filepath.Join("..", "..", "..", "lab", ".lab-ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem)
	port := env["LAB_LDAPS_PORT"]
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Second)
	defer cancel()
	cred := ad.Credential{BindName: "svc-activediq@lab.activediq.test", Password: secret.FromBytes([]byte(env["LAB_SVC_PASSWORD"]))}
	openAt := func(ctx context.Context, _ string) (*ad.Session, error) {
		return ad.Open(ctx, ad.Config{Servers: []string{"localhost:" + port}, RootCAs: pool, PageSize: 500, Credential: cred, Timeout: 10 * time.Second})
	}
	sess, err := openAt(ctx, "")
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
	read1 := func(dn string, attrs ...string) *ldap.Entry {
		t.Helper()
		r, err := admin.Search(ldap.NewSearchRequest(dn, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", attrs, nil))
		if err != nil || len(r.Entries) != 1 {
			t.Fatalf("direct read of %q: %v", dn, err)
		}
		return r.Entries[0]
	}
	rootDSE := read1("", "dsServiceName", "highestCommittedUSN")
	forestGUID, err := guid.FromBytes(read1(labDom, "objectGUID").GetRawAttributeValue("objectGUID"))
	if err != nil {
		t.Fatal(err)
	}
	ident := &connectorv1.DirectoryIdentity{Identity: &connectorv1.DirectoryIdentity_AdForest{AdForest: &connectorv1.AdForestIdentity{
		ForestRootNcGuid: provider.GUIDToWire(forestGUID)}}}
	prov := adprov.NewADProvider(sess, nil, ident, &memPins{})
	prov.OpenDC = openAt
	// The production rows: the provider's facets plus the write group's table (service.Capabilities).
	h, err := read.New(prov, read.WithOperations(func() []*connectorv1.OperationSupport {
		return append(provider.Supports(prov), write.Capabilities()...)
	}))
	if err != nil {
		t.Fatal(err)
	}
	req := &connectorv1.DescribeRequest{Connection: &connectorv1.ConnectionRef{ConnectionId: "c1", DirectoryIdentity: ident}}
	resp, err := h.Describe(ctx, req)
	if err != nil {
		t.Fatal(err)
	}

	// CC-DESC-01
	if resp.GetContract() != "activediq.connector.v1" || resp.GetContractMinor() < 1 || resp.GetProviderKind() != connectorv1.ProviderKind_PROVIDER_KIND_AD {
		t.Errorf("01: contract %q minor %d kind %v", resp.GetContract(), resp.GetContractMinor(), resp.GetProviderKind())
	}
	ops := map[connectorv1.Operation]connectorv1.SupportState{}
	for _, o := range resp.GetOperations() {
		ops[o.GetOperation()] = o.GetState()
	}
	supported, reserved := connectorv1.SupportState_SUPPORT_STATE_SUPPORTED, connectorv1.SupportState_SUPPORT_STATE_RESERVED
	for op, want := range map[connectorv1.Operation]connectorv1.SupportState{
		connectorv1.Operation_OPERATION_DESCRIBE: supported, connectorv1.Operation_OPERATION_DESCRIBE_SCHEMA: supported,
		connectorv1.Operation_OPERATION_READ: supported, connectorv1.Operation_OPERATION_SCOPED_SEARCH: supported,
		connectorv1.Operation_OPERATION_CHANGE_FEED: supported, connectorv1.Operation_OPERATION_READ_PER_DC: supported,
		connectorv1.Operation_OPERATION_READ_SECRET: reserved, connectorv1.Operation_OPERATION_VERIFY_USER: reserved,
		connectorv1.Operation_OPERATION_VERIFY_CONNECTION: supported,
		connectorv1.Operation_OPERATION_PLAN:              supported, connectorv1.Operation_OPERATION_APPLY: supported,
	} {
		if got, ok := ops[op]; !ok || got != want {
			t.Errorf("01: operation %v = %v (present %v), want %v", op, got, ok, want)
		}
	}
	if dom := read1(labDom, "objectSid"); len(dom.GetRawAttributeValue("objectSid")) == 0 {
		t.Error("01: lab forest root has no objectSid")
	} else {
		found := false
		for _, nc := range resp.GetNamingContexts() {
			if nc.GetKind() == connectorv1.NamingContextKind_NAMING_CONTEXT_KIND_DOMAIN && string(nc.GetDomainSid().GetValue()) == string(dom.GetRawAttributeValue("objectSid")) {
				found = true
			}
		}
		if !found {
			t.Error("01: no domain NC carries the lab forest root SID")
		}
	}
	if string(resp.GetDirectoryIdentity().GetAdForest().GetForestRootNcGuid().GetValue()) != string(provider.GUIDToWire(forestGUID).GetValue()) {
		t.Error("01: directory identity is not the lab forest root")
	}
	// CC-DESC-02: forest settings equal the direct read; an absent tombstoneLifetime stays unset.
	dsObj := read1("CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration,"+labDom, "tombstoneLifetime", "msDS-DeletedObjectLifetime")
	fs := resp.GetForestSettings()
	if fs == nil {
		t.Fatal("02: no forest_settings")
	}
	if v := dsObj.GetAttributeValue("tombstoneLifetime"); v == "" {
		if fs.TombstoneLifetimeDays != nil {
			t.Errorf("02: tombstone_lifetime_days set (%d) though the attribute is absent", fs.GetTombstoneLifetimeDays())
		}
	} else if n, _ := strconv.Atoi(v); fs.TombstoneLifetimeDays == nil || int(fs.GetTombstoneLifetimeDays()) != n {
		t.Errorf("02: tombstone %v, directory says %s", fs.TombstoneLifetimeDays, v)
	}
	if v := dsObj.GetAttributeValue("msDS-DeletedObjectLifetime"); (v == "") != (fs.DeletedObjectLifetimeDays == nil) {
		t.Errorf("02: deleted-object lifetime %v, directory says %q", fs.DeletedObjectLifetimeDays, v)
	}
	t.Logf("02: forest settings %v (directory tombstoneLifetime=%q)", fs, dsObj.GetAttributeValue("tombstoneLifetime"))

	// CC-DESC-03: the DC's facts.
	if len(resp.GetDomainControllers()) != 1 {
		t.Fatalf("03: %d DCs listed, the lab has one: %v", len(resp.GetDomainControllers()), resp.GetDomainControllers())
	}
	dc := resp.GetDomainControllers()[0]
	ntds := rootDSE.GetAttributeValue("dsServiceName")
	nt := read1(ntds, "objectGUID", "invocationId")
	if string(dc.GetIdentity().GetDsaGuid().GetValue()) != string(wireOf(t, nt.GetRawAttributeValue("objectGUID"))) ||
		string(dc.GetIdentity().GetInvocationId().GetValue()) != string(wireOf(t, nt.GetRawAttributeValue("invocationId"))) {
		t.Error("03: dsa_guid / invocation_id differ from the NTDS Settings object")
	}
	if !dc.GetReachable() || dc.GetIdentity().GetSite() == "" || dc.GetIdentity().GetDnsHostname() == "" {
		t.Errorf("03: dc = %v", dc)
	}
	// Samba refuses a validFSMOs request (operations error), so the fSMORoleOwner of the domain head is
	// the evidence; the stale-owner cross-check is the Windows case CC-DESC-09.
	owner := read1(labDom, "fSMORoleOwner").GetAttributeValue("fSMORoleOwner")
	wantPDC := connectorv1.TriState_TRI_STATE_FALSE
	if strings.EqualFold(owner, ntds) {
		wantPDC = connectorv1.TriState_TRI_STATE_TRUE
	}
	if dc.GetIsPdcEmulator() != wantPDC {
		t.Errorf("03: is_pdc_emulator = %v, directory says %v", dc.GetIsPdcEmulator(), wantPDC)
	}
	t.Logf("03: dc %v (owner %s)", dc, owner)

	// CC-DESC-04: wrong identity, no read.
	other := &connectorv1.DirectoryIdentity{Identity: &connectorv1.DirectoryIdentity_AdForest{AdForest: &connectorv1.AdForestIdentity{
		ForestRootNcGuid: &connectorv1.Guid{Value: []byte("fedcba9876543210")}}}}
	_, err = h.Describe(ctx, &connectorv1.DescribeRequest{Connection: &connectorv1.ConnectionRef{ConnectionId: "c1", DirectoryIdentity: other}})
	if err == nil || !strings.Contains(err.Error(), "DIRECTORY_IDENTITY_MISMATCH") {
		t.Errorf("04: %v", err)
	}

	// CC-DESC-06: features carry a source; FEED_DELETIONS UNVERIFIED, FEED_FULL_START UNSUPPORTED.
	feat := map[connectorv1.Feature]*connectorv1.FeatureSupport{}
	for _, f := range resp.GetFeatures() {
		feat[f.GetFeature()] = f
		if f.GetSource() == connectorv1.SupportSource_SUPPORT_SOURCE_UNSPECIFIED {
			t.Errorf("06: %v has no source", f.GetFeature())
		}
	}
	if feat[connectorv1.Feature_FEATURE_FEED_DELETIONS].GetState() != connectorv1.SupportState_SUPPORT_STATE_UNVERIFIED ||
		feat[connectorv1.Feature_FEATURE_FEED_FULL_START].GetState() != connectorv1.SupportState_SUPPORT_STATE_UNSUPPORTED {
		t.Errorf("06: deletions %v, full start %v", feat[connectorv1.Feature_FEATURE_FEED_DELETIONS], feat[connectorv1.Feature_FEATURE_FEED_FULL_START])
	}

	// CC-DESC-07: limits equal the DC's lDAPAdminLimits (or the documented defaults).
	wantPage, wantRange := uint32(1000), uint32(1500)
	pol, err := admin.Search(ldap.NewSearchRequest("CN=Default Query Policy,CN=Query-Policies,CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration,"+labDom,
		ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", []string{"lDAPAdminLimits"}, nil))
	if err == nil && len(pol.Entries) == 1 {
		for _, v := range pol.Entries[0].GetAttributeValues("lDAPAdminLimits") {
			k, val, _ := strings.Cut(v, "=")
			n, _ := strconv.Atoi(val)
			switch strings.ToLower(k) {
			case "maxpagesize":
				wantPage = uint32(n)
			case "maxvalrange":
				wantRange = uint32(n)
			}
		}
	}
	if resp.GetLimits().GetMaxPageSize() != min(wantPage, ad.MaxPageSize) || resp.GetLimits().GetMaxValueRange() != wantRange {
		t.Errorf("07: limits %v, directory says page %d range %d", resp.GetLimits(), wantPage, wantRange)
	}

	// CC-DESC-05: no DC reachable. The session goes away and every DC dial lands on a closed port.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := ln.Addr().String()
	ln.Close()
	prov.OpenDC = func(ctx context.Context, _ string) (*ad.Session, error) {
		return ad.Open(ctx, ad.Config{Servers: []string{closed}, RootCAs: pool, Credential: cred, Timeout: 3 * time.Second})
	}
	sess.Close()
	cached, err := h.Describe(ctx, req)
	if err != nil {
		t.Fatalf("05: cached answer expected: %v", err)
	}
	if cached.GetHealth() != connectorv1.HealthState_HEALTH_STATE_UNAVAILABLE || len(cached.GetDomainControllers()) != 1 ||
		cached.GetDomainControllers()[0].GetReachable() || cached.GetDomainControllers()[0].GetError() == nil {
		t.Errorf("05: cached = health %v dcs %v", cached.GetHealth(), cached.GetDomainControllers())
	}
	fresh, err := read.New(prov)
	if err != nil {
		t.Fatal(err)
	}
	_, err = fresh.Describe(ctx, req)
	if err == nil || !strings.Contains(err.Error(), "UNREACHABLE_DC") {
		t.Fatalf("05: first Describe with no DC = %v", err)
	}
}

func wireOf(t *testing.T, raw []byte) []byte {
	t.Helper()
	g, err := guid.FromBytes(raw)
	if err != nil {
		t.Fatal(err)
	}
	return provider.GUIDToWire(g).GetValue()
}
