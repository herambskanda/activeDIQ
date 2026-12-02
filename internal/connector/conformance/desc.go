package conformance

import (
	"context"
	"strconv"
	"strings"

	"github.com/go-ldap/ldap/v3"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/skenzeriq/activediq/internal/connector/ad"
	"github.com/skenzeriq/activediq/internal/connector/provider"
	"github.com/skenzeriq/activediq/internal/directory/attr/guid"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

func (c *Case) describe(ctx context.Context, cl connectorv1.ConnectorClient) (*connectorv1.DescribeResponse, error) {
	return cl.Describe(ctx, &connectorv1.DescribeRequest{Connection: c.Conn()})
}

// wireGUID is the contract's wire form of an AD objectGUID read as raw bytes.
func wireGUID(raw []byte) []byte {
	g, err := guid.FromBytes(raw)
	if err != nil {
		return nil
	}
	return provider.GUIDToWire(g).GetValue()
}

// CC-DESC-01: provider kind, contract, minor, directory identity equals the forest root, the
// operation table.
func descIdentityAndOperations(ctx context.Context, c *Case) error {
	resp, err := c.describe(ctx, c.Main())
	if err != nil {
		return err
	}
	var v verdict
	if resp.GetContract() != "activediq.connector.v1" || resp.GetContractMinor() < 1 || resp.GetProviderKind() != connectorv1.ProviderKind_PROVIDER_KIND_AD {
		v.Errorf("contract %q minor %d kind %v", resp.GetContract(), resp.GetContractMinor(), resp.GetProviderKind())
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
			v.Errorf("operation %v = %v (present %v), want %v", op, got, ok, want)
		}
	}
	if string(resp.GetDirectoryIdentity().GetAdForest().GetForestRootNcGuid().GetValue()) != string(provider.GUIDToWire(c.Lab.ForestGUID).GetValue()) {
		v.Errorf("directory identity is not the lab forest root")
	}
	sid := c.Lab.Read(c.tb, LabDomainDN, "objectSid").GetRawAttributeValue("objectSid")
	found := false
	for _, nc := range resp.GetNamingContexts() {
		if nc.GetKind() == connectorv1.NamingContextKind_NAMING_CONTEXT_KIND_DOMAIN && len(sid) > 0 && string(nc.GetDomainSid().GetValue()) == string(sid) {
			found = true
		}
	}
	if !found {
		v.Errorf("no domain NC carries the lab forest root SID")
	}
	return v.err()
}

// CC-DESC-02: forest settings equal the direct read; an absent tombstoneLifetime stays unset.
func descTopology(ctx context.Context, c *Case) error {
	resp, err := c.describe(ctx, c.Main())
	if err != nil {
		return err
	}
	var v verdict
	kinds := map[connectorv1.NamingContextKind]bool{}
	for _, nc := range resp.GetNamingContexts() {
		kinds[nc.GetKind()] = true
		if len(nc.GetNcGuid().GetValue()) == 0 {
			v.Errorf("naming context %q has no GUID", nc.GetKind())
		}
	}
	for _, k := range []connectorv1.NamingContextKind{connectorv1.NamingContextKind_NAMING_CONTEXT_KIND_DOMAIN,
		connectorv1.NamingContextKind_NAMING_CONTEXT_KIND_CONFIGURATION, connectorv1.NamingContextKind_NAMING_CONTEXT_KIND_SCHEMA} {
		if !kinds[k] {
			v.Errorf("no %v naming context", k)
		}
	}
	dsObj := c.Lab.Read(c.tb, "CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration,"+LabDomainDN, "tombstoneLifetime", "msDS-DeletedObjectLifetime")
	fs := resp.GetForestSettings()
	if fs == nil {
		v.Errorf("no forest_settings")
		return v.err()
	}
	if s := dsObj.GetAttributeValue("tombstoneLifetime"); s == "" {
		if fs.TombstoneLifetimeDays != nil {
			v.Errorf("tombstone_lifetime_days set (%d) though the attribute is absent", fs.GetTombstoneLifetimeDays())
		}
	} else if n, _ := strconv.Atoi(s); fs.TombstoneLifetimeDays == nil || int(fs.GetTombstoneLifetimeDays()) != n {
		v.Errorf("tombstone %v, directory says %s", fs.TombstoneLifetimeDays, s)
	}
	if s := dsObj.GetAttributeValue("msDS-DeletedObjectLifetime"); (s == "") != (fs.DeletedObjectLifetimeDays == nil) {
		v.Errorf("deleted-object lifetime %v, directory says %q", fs.DeletedObjectLifetimeDays, s)
	}
	return v.err()
}

// CC-DESC-03: the DC's facts equal its NTDS Settings object; PDC from the domain head's fSMORoleOwner.
func descDCFacts(ctx context.Context, c *Case) error {
	resp, err := c.describe(ctx, c.Main())
	if err != nil {
		return err
	}
	var v verdict
	if len(resp.GetDomainControllers()) != 1 {
		v.Errorf("%d DCs listed, the lab has one", len(resp.GetDomainControllers()))
		return v.err()
	}
	dc := resp.GetDomainControllers()[0]
	ntds := c.Lab.Read(c.tb, "", "dsServiceName").GetAttributeValue("dsServiceName")
	nt := c.Lab.Read(c.tb, ntds, "objectGUID", "invocationId")
	if string(dc.GetIdentity().GetDsaGuid().GetValue()) != string(wireGUID(nt.GetRawAttributeValue("objectGUID"))) {
		v.Errorf("dsa_guid differs from the NTDS Settings object")
	}
	if string(dc.GetIdentity().GetInvocationId().GetValue()) != string(wireGUID(nt.GetRawAttributeValue("invocationId"))) {
		v.Errorf("invocation_id differs from the NTDS Settings object")
	}
	if !dc.GetReachable() || dc.GetIdentity().GetSite() == "" || dc.GetIdentity().GetDnsHostname() == "" {
		v.Errorf("dc = %v", dc)
	}
	// Samba refuses a validFSMOs request, so the fSMORoleOwner of the domain head is the evidence; the
	// stale-owner cross-check is the Windows case CC-DESC-09.
	owner := c.Lab.Read(c.tb, LabDomainDN, "fSMORoleOwner").GetAttributeValue("fSMORoleOwner")
	want := connectorv1.TriState_TRI_STATE_FALSE
	if strings.EqualFold(owner, ntds) {
		want = connectorv1.TriState_TRI_STATE_TRUE
	}
	if dc.GetIsPdcEmulator() != want {
		v.Errorf("is_pdc_emulator = %v, directory says %v", dc.GetIsPdcEmulator(), want)
	}
	return v.err()
}

// CC-DESC-04: a request for another directory is refused with DIRECTORY_IDENTITY_MISMATCH.
func descWrongIdentity(ctx context.Context, c *Case) error {
	other := &connectorv1.DirectoryIdentity{Identity: &connectorv1.DirectoryIdentity_AdForest{AdForest: &connectorv1.AdForestIdentity{
		ForestRootNcGuid: &connectorv1.Guid{Value: []byte("fedcba9876543210")}}}}
	_, err := c.Main().Describe(ctx, &connectorv1.DescribeRequest{Connection: &connectorv1.ConnectionRef{ConnectionId: labConnID, DirectoryIdentity: other}})
	if !c.refusedAs(err, connectorv1.ErrorCode_ERROR_CODE_DIRECTORY_IDENTITY_MISMATCH, codes.InvalidArgument) {
		return &mismatch{"a foreign directory identity", err}
	}
	return nil
}

// refusedAs reports whether err is the refusal of the contract code want. A transport that carries the
// ConnectorError detail must deliver exactly that code. One that does not (Target.CarriesErrorDetail)
// is held to the gRPC status the code maps to, and the case logs the weaker check.
func (c *Case) refusedAs(err error, want connectorv1.ErrorCode, grpcWant codes.Code) bool {
	if err == nil {
		return false
	}
	if c.Target.CarriesErrorDetail() {
		return connectorError(err).GetCode() == want
	}
	c.tb.Logf("target %q does not carry the ConnectorError detail: %v checked by its gRPC status %v only (CC-ERR-01)", c.Target.Name(), want, grpcWant)
	return status.Code(err) == grpcWant
}

// connectorError is the contract error a call failed with: the ConnectorError the connector put in the
// gRPC status details (nil when the failure carries none, which no refusal of the contract does).
func connectorError(err error) *connectorv1.ConnectorError {
	st, ok := status.FromError(err)
	if !ok {
		return nil
	}
	for _, d := range st.Details() {
		if ce, ok := d.(*connectorv1.ConnectorError); ok {
			return ce
		}
	}
	return nil
}

type mismatch struct {
	what string
	err  error
}

func (m *mismatch) Error() string {
	if m.err == nil {
		return m.what + ": no error, want the refusal"
	}
	return m.what + ": " + m.err.Error()
}

// CC-DESC-05: with no DC reachable a connector that has never described answers UNREACHABLE_DC; one that
// has answers from its cache with health UNAVAILABLE and the per-DC errors. The DC is taken away by
// cutting the proxy the connector's session runs through.
func descNoDCReachable(ctx context.Context, c *Case) error {
	var v verdict

	// Never described: the first Describe finds no DC.
	p1 := c.Lab.NewProxy(c.tb)
	cold := c.Fresh([]string{p1.Addr()})
	p1.Cut()
	_, err := c.describe(ctx, cold)
	if !c.refusedAs(err, connectorv1.ErrorCode_ERROR_CODE_UNREACHABLE_DC, codes.Unavailable) {
		v.Errorf("first Describe with no DC = %v, want UNREACHABLE_DC", err)
	} else if c.Target.CarriesErrorDetail() && len(connectorError(err).GetUnreachable().GetAttempts()) == 0 {
		v.Errorf("UNREACHABLE_DC names no attempt per DC")
	}

	// Previously described: the cache answers, unavailable, with the DC's error.
	p2 := c.Lab.NewProxy(c.tb)
	warm := c.Fresh([]string{p2.Addr()})
	if _, err := c.describe(ctx, warm); err != nil {
		v.Errorf("Describe before the DC went away: %v", err)
		return v.err()
	}
	p2.Cut()
	cached, err := c.describe(ctx, warm)
	if err != nil {
		v.Errorf("cached answer expected: %v", err)
		return v.err()
	}
	if cached.GetHealth() != connectorv1.HealthState_HEALTH_STATE_UNAVAILABLE || len(cached.GetDomainControllers()) != 1 ||
		cached.GetDomainControllers()[0].GetReachable() || cached.GetDomainControllers()[0].GetError() == nil {
		v.Errorf("cached answer: health %v dcs %v", cached.GetHealth(), cached.GetDomainControllers())
	}
	return v.err()
}

// CC-DESC-06: features carry a source; FEED_DELETIONS is UNVERIFIED and FEED_FULL_START UNSUPPORTED on AD.
func descFeatures(ctx context.Context, c *Case) error {
	resp, err := c.describe(ctx, c.Main())
	if err != nil {
		return err
	}
	var v verdict
	feat := map[connectorv1.Feature]*connectorv1.FeatureSupport{}
	for _, f := range resp.GetFeatures() {
		feat[f.GetFeature()] = f
		if f.GetSource() == connectorv1.SupportSource_SUPPORT_SOURCE_UNSPECIFIED {
			v.Errorf("%v has no source", f.GetFeature())
		}
	}
	if feat[connectorv1.Feature_FEATURE_FEED_DELETIONS].GetState() != connectorv1.SupportState_SUPPORT_STATE_UNVERIFIED {
		v.Errorf("FEED_DELETIONS = %v, want UNVERIFIED", feat[connectorv1.Feature_FEATURE_FEED_DELETIONS].GetState())
	}
	if feat[connectorv1.Feature_FEATURE_FEED_FULL_START].GetState() != connectorv1.SupportState_SUPPORT_STATE_UNSUPPORTED {
		v.Errorf("FEED_FULL_START = %v, want UNSUPPORTED", feat[connectorv1.Feature_FEATURE_FEED_FULL_START].GetState())
	}
	return v.err()
}

// CC-DESC-07: limits equal the DC's lDAPAdminLimits, or the documented defaults when unreadable.
func descLimits(ctx context.Context, c *Case) error {
	resp, err := c.describe(ctx, c.Main())
	if err != nil {
		return err
	}
	wantPage, wantRange := uint32(1000), uint32(1500)
	pol, err := c.Lab.Admin.Search(ldap.NewSearchRequest("CN=Default Query Policy,CN=Query-Policies,CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration,"+LabDomainDN,
		ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", []string{"lDAPAdminLimits"}, nil))
	if err == nil && len(pol.Entries) == 1 {
		for _, s := range pol.Entries[0].GetAttributeValues("lDAPAdminLimits") {
			k, val, _ := strings.Cut(s, "=")
			n, _ := strconv.Atoi(val)
			switch strings.ToLower(k) {
			case "maxpagesize":
				wantPage = uint32(n)
			case "maxvalrange":
				wantRange = uint32(n)
			}
		}
	}
	var v verdict
	if resp.GetLimits().GetMaxPageSize() != min(wantPage, ad.MaxPageSize) || resp.GetLimits().GetMaxValueRange() != wantRange {
		v.Errorf("limits %v, directory says page %d range %d", resp.GetLimits(), wantPage, wantRange)
	}
	return v.err()
}
