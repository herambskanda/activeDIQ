package read_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/connector/ad"
	"github.com/skenzeriq/activediq/internal/connector/provider"
	"github.com/skenzeriq/activediq/internal/directory/attr/guid"
	"github.com/skenzeriq/activediq/internal/directory/client"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// detailing adds the detail half of Describe to the topology fake.
type detailing struct {
	*describing
	provider.Feeder // present so the feed rows are declared; never called here
	dcs             []provider.DC
	facts           map[string]*ad.DCFacts // by host; "" is the bound DC
	ferr            map[string]error
	fs              ad.ForestSettings
}

func (d *detailing) DomainControllerList(context.Context, guid.GUID) ([]provider.DC, error) {
	return d.dcs, nil
}
func (d *detailing) DCFacts(_ context.Context, host, _ string) (*ad.DCFacts, error) {
	if e := d.ferr[host]; e != nil {
		return nil, e
	}
	return d.facts[host], nil
}
func (d *detailing) ForestSettings(context.Context) (ad.ForestSettings, error) { return d.fs, nil }

func (d *detailing) Servers() []string { return []string{"dc1.lab.test", "dc2.lab.test"} }

func newDetailing() *detailing {
	top := &ad.Topology{NamingContexts: []ad.NamingContext{
		{GUID: g(domGUID), Kind: ad.NCDomain, Head: "DC=lab,DC=test", FunctionalLevel: 7, HasFunctionalLevel: true},
	}, Limits: ad.ServerLimits{MaxPageSize: 1000, MaxValueRange: 1500}}
	days := uint32(180)
	return &detailing{
		describing: &describing{src: &src{dsa: dsaA}, top: top},
		dcs: []provider.DC{
			{Host: "dc1.lab.test", Site: "Default-First-Site-Name", DSAGUID: g(dsaA)},
			{Host: "dc2.lab.test", Site: "Branch", DSAGUID: g(dsaB), RODC: true, RODCKnown: true},
		},
		facts: map[string]*ad.DCFacts{
			"": {Identity: ad.DCIdentity{DSAGUID: g(dsaA), InvocationID: g(objGUID), DNSHostName: "dc1.lab.test", Site: "Default-First-Site-Name"},
				PDC: ad.TriTrue, HighestCommittedUSN: 5000, DCTime: time.Now(), SupportsDirSync: true, SupportsShowDeleted: true},
		},
		ferr: map[string]error{"dc2.lab.test": ad.NewError(ad.CodeUnreachable)},
		fs:   ad.ForestSettings{RecycleBin: ad.TriFalse, DeletedObjectLifetimeDay: &days},
	}
}

// CC-DESC-01/02/03/06 over a fake: contract_minor, DC facts with UNKNOWN for what the DC does not
// expose, forest settings with the absent tombstoneLifetime unset, features with their source.
func TestDescribeDetailSections(t *testing.T) {
	d := newDetailing()
	resp, err := start(t, d).Describe(context.Background(), describeReq())
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetContractMinor() < 1 {
		t.Errorf("minor %d", resp.GetContractMinor())
	}
	fs := resp.GetForestSettings()
	if fs == nil || fs.TombstoneLifetimeDays != nil || fs.GetDeletedObjectLifetimeDays() != 180 || fs.GetRecycleBinEnabled() != connectorv1.TriState_TRI_STATE_FALSE {
		t.Errorf("forest settings = %v", fs)
	}
	if len(resp.GetDomainControllers()) != 2 {
		t.Fatalf("dcs = %v", resp.GetDomainControllers())
	}
	a, b := resp.GetDomainControllers()[0], resp.GetDomainControllers()[1]
	if !a.GetReachable() || a.GetIsPdcEmulator() != connectorv1.TriState_TRI_STATE_TRUE || a.GetIdentity().GetInvocationId() == nil || a.GetIdentity().GetSite() == "" {
		t.Errorf("bound dc = %v", a)
	}
	// Not exposed by this DC: UNKNOWN, never FALSE; the functionality is unset, never 0.
	if a.GetIsGlobalCatalog() != connectorv1.TriState_TRI_STATE_UNKNOWN || a.GetIsRodc() != connectorv1.TriState_TRI_STATE_UNKNOWN || a.DomainControllerFunctionality != nil {
		t.Errorf("unexposed facts defaulted: %v", a)
	}
	if b.GetReachable() || b.GetError().GetCode() != connectorv1.ErrorCode_ERROR_CODE_UNREACHABLE_DC || b.GetIsRodc() != connectorv1.TriState_TRI_STATE_TRUE {
		t.Errorf("stopped dc = %v", b)
	}
	if resp.GetHealth() != connectorv1.HealthState_HEALTH_STATE_DEGRADED {
		t.Errorf("health = %v with a stopped DC", resp.GetHealth())
	}
	feat := map[connectorv1.Feature]*connectorv1.FeatureSupport{}
	for _, f := range resp.GetFeatures() {
		feat[f.GetFeature()] = f
		if f.GetSource() == connectorv1.SupportSource_SUPPORT_SOURCE_UNSPECIFIED {
			t.Errorf("feature %v has no source", f.GetFeature())
		}
	}
	if feat[connectorv1.Feature_FEATURE_FEED_DELETIONS].GetState() != connectorv1.SupportState_SUPPORT_STATE_UNVERIFIED {
		t.Errorf("FEED_DELETIONS = %v", feat[connectorv1.Feature_FEATURE_FEED_DELETIONS])
	}
	if feat[connectorv1.Feature_FEATURE_FEED_FULL_START].GetState() != connectorv1.SupportState_SUPPORT_STATE_UNSUPPORTED {
		t.Errorf("FEED_FULL_START = %v", feat[connectorv1.Feature_FEATURE_FEED_FULL_START])
	}
}

func remoteCode(t *testing.T, err error) (*client.RemoteError, bool) {
	t.Helper()
	var re *client.RemoteError
	ok := errors.As(client.FromStatus(err), &re)
	return re, ok
}

// CC-DESC-05: no DC reachable and nothing described before is UNREACHABLE_DC with an attempt per DC;
// after a successful Describe the same outage is answered from the last answer, UNAVAILABLE.
func TestDescribeUnreachableAndCached(t *testing.T) {
	d := newDetailing()
	cli := start(t, d)
	d.src.boundErr = ad.NewError(ad.CodeUnreachable)
	d.ferr["dc1.lab.test"] = ad.NewError(ad.CodeUnreachable)
	_, err := cli.Describe(context.Background(), describeReq())
	re, ok := remoteCode(t, err)
	if !ok || re.Err.GetCode() != connectorv1.ErrorCode_ERROR_CODE_UNREACHABLE_DC {
		t.Fatalf("first answer = %v", err)
	}
	if n := len(re.Err.GetUnreachable().GetAttempts()); n != 2 {
		t.Errorf("attempts = %v", re.Err.GetUnreachable())
	}
	for _, a := range re.Err.GetUnreachable().GetAttempts() {
		if a.GetFailure() == connectorv1.DcFailure_DC_FAILURE_UNSPECIFIED || a.GetDnsHostname() == "" {
			t.Errorf("attempt without cause: %v", a)
		}
	}

	d.src.boundErr = nil
	delete(d.ferr, "dc1.lab.test")
	if _, err := cli.Describe(context.Background(), describeReq()); err != nil {
		t.Fatal(err)
	}
	d.src.boundErr = ad.NewError(ad.CodeUnreachable)
	d.ferr["dc1.lab.test"] = ad.NewError(ad.CodeUnreachable)
	resp, err := cli.Describe(context.Background(), describeReq())
	if err != nil {
		t.Fatalf("cached answer expected: %v", err)
	}
	if resp.GetHealth() != connectorv1.HealthState_HEALTH_STATE_UNAVAILABLE || len(resp.GetDomainControllers()) != 2 {
		t.Fatalf("cached = %v", resp)
	}
	for _, dc := range resp.GetDomainControllers() {
		if dc.GetReachable() || dc.GetError().GetCode() != connectorv1.ErrorCode_ERROR_CODE_UNREACHABLE_DC {
			t.Errorf("dc in cached answer = %v", dc)
		}
	}
}

// A host that answers with another DC's identity (stale DNS, re-IP) is not the listed DC: it is
// listed unreachable and none of the answering DC's facts are taken.
func TestDescribeDCIdentityMismatch(t *testing.T) {
	d := newDetailing()
	delete(d.ferr, "dc2.lab.test")
	d.dcs[1].RODC, d.dcs[1].RODCKnown = false, false
	d.facts["dc2.lab.test"] = &ad.DCFacts{
		Identity: ad.DCIdentity{DSAGUID: g(dsaA), InvocationID: g(objGUID), DNSHostName: "evil.lab.test", Site: "X"},
		PDC:      ad.TriTrue,
	}
	resp, err := start(t, d).Describe(context.Background(), describeReq())
	if err != nil {
		t.Fatal(err)
	}
	b := resp.GetDomainControllers()[1]
	if b.GetReachable() || b.GetError().GetCode() != connectorv1.ErrorCode_ERROR_CODE_UNREACHABLE_DC ||
		b.GetIsPdcEmulator() == connectorv1.TriState_TRI_STATE_TRUE || b.GetIdentity().GetInvocationId() != nil ||
		b.GetIdentity().GetSite() == "X" || b.GetIdentity().GetDnsHostname() == "evil.lab.test" {
		t.Errorf("mismatched dc = %v", b)
	}
	// The bound session must report the bound DSA GUID too.
	d = newDetailing()
	d.facts[""].Identity.DSAGUID = g(dsaB)
	resp, err = start(t, d).Describe(context.Background(), describeReq())
	if err == nil && resp.GetDomainControllers()[0].GetReachable() {
		t.Errorf("bound dc accepted with a foreign identity: %v", resp.GetDomainControllers()[0])
	}
}
