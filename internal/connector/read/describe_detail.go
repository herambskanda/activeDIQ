package read

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/skenzeriq/activediq/internal/connector/ad"
	"github.com/skenzeriq/activediq/internal/connector/provider"
	"github.com/skenzeriq/activediq/internal/connector/refusal"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

const (
	// dcProbeTimeout bounds the facts read from one DC, so a slow WAN DC cannot hold Describe.
	dcProbeTimeout = 8 * time.Second
	// dcProbeParallel bounds the DCs probed at once (the customer's DCs are not to be hammered).
	dcProbeParallel = 4
	// maxClockSkew is what Kerberos tolerates (five minutes); beyond it the clock check degrades.
	maxClockSkew = 5 * time.Minute
	// maxMessageBytes is the provisional response ceiling of §4.
	maxMessageBytes = 1 << 20
)

// withReadRows adds the read-group rows nothing else supplies: Describe itself, the change feed and
// the per-DC read, each only when the provider has the facet, plus the reserved rows.
func (h *Handler) withReadRows(rows []*connectorv1.OperationSupport) []*connectorv1.OperationSupport {
	have := map[connectorv1.Operation]bool{}
	for _, r := range rows {
		have[r.GetOperation()] = true
	}
	add := func(op connectorv1.Operation, ok bool, reason string) {
		if have[op] {
			return
		}
		r := &connectorv1.OperationSupport{Operation: op, State: connectorv1.SupportState_SUPPORT_STATE_SUPPORTED}
		if !ok {
			r.State, r.Reason = connectorv1.SupportState_SUPPORT_STATE_UNSUPPORTED, reason
		}
		rows = append(rows, r)
	}
	_, feed := h.prov.(provider.Feeder)
	_, perDC := h.prov.(provider.PerDCReader)
	add(connectorv1.Operation_OPERATION_DESCRIBE, true, "")
	add(connectorv1.Operation_OPERATION_CHANGE_FEED, feed, "provider has no feeder facet")
	add(connectorv1.Operation_OPERATION_READ_PER_DC, perDC, "provider has no per-DC reader facet")
	_, schema := h.prov.(provider.SchemaDescriber)
	add(connectorv1.Operation_OPERATION_DESCRIBE_SCHEMA, schema, "provider has no schema-describer facet")
	// Reserved by the contract (§4): named so a caller sees them, never served.
	for _, op := range []connectorv1.Operation{connectorv1.Operation_OPERATION_READ_SECRET, connectorv1.Operation_OPERATION_VERIFY_USER} {
		if !have[op] {
			rows = append(rows, &connectorv1.OperationSupport{Operation: op, State: connectorv1.SupportState_SUPPORT_STATE_RESERVED})
		}
	}
	return rows
}

func triFromBool(b bool) ad.Tri {
	if b {
		return ad.TriTrue
	}
	return ad.TriFalse
}

func triState(t ad.Tri) connectorv1.TriState {
	switch t {
	case ad.TriTrue:
		return connectorv1.TriState_TRI_STATE_TRUE
	case ad.TriFalse:
		return connectorv1.TriState_TRI_STATE_FALSE
	}
	return connectorv1.TriState_TRI_STATE_UNKNOWN
}

// describeDetail fills forest settings, features, the DC list and health.
func (h *Handler) describeDetail(ctx context.Context, dd provider.DetailDescriber, out *connectorv1.DescribeResponse, bound *connectorv1.DcIdentity, domain *ad.NamingContext) error {
	fs, err := dd.ForestSettings(ctx)
	if err != nil {
		return describeErr(err, bound)
	}
	out.ForestSettings = &connectorv1.ForestSettings{
		RecycleBinEnabled:         triState(fs.RecycleBin),
		TombstoneLifetimeDays:     fs.TombstoneDays,
		DeletedObjectLifetimeDays: fs.DeletedObjectLifetimeDay,
		ForestFunctionalLevel:     fs.ForestFunctionality,
	}
	out.Features = h.features(fs)
	out.Limits.MaxMessageBytes = maxMessageBytes

	var dcs []*connectorv1.DomainControllerInfo
	if domain != nil {
		list, err := dd.DomainControllerList(ctx, domain.GUID)
		if err != nil {
			return describeErr(err, bound)
		}
		dcs = h.probeDCs(ctx, dd, list, bound, domain)
	}
	out.DomainControllers = dcs
	out.Health, out.HealthChecks = h.health(dcs, bound, out.GetSchemaFingerprint() != "")
	return nil
}

func describeErr(err error, dc *connectorv1.DcIdentity) error {
	if ad.CodeOf(err) == ad.CodeUnreachable {
		return err
	}
	return mapAD(err, dc)
}

func (h *Handler) features(fs ad.ForestSettings) []*connectorv1.FeatureSupport {
	_, feed := h.prov.(provider.Feeder)
	_, perDC := h.prov.(provider.PerDCReader)
	_, search := h.prov.(provider.Searcher)
	f := func(ft connectorv1.Feature, st connectorv1.SupportState, src connectorv1.SupportSource, detail string) *connectorv1.FeatureSupport {
		return &connectorv1.FeatureSupport{Feature: ft, State: st, Source: src, Detail: detail}
	}
	yes := func(ok bool) connectorv1.SupportState {
		if ok {
			return connectorv1.SupportState_SUPPORT_STATE_SUPPORTED
		}
		return connectorv1.SupportState_SUPPORT_STATE_UNSUPPORTED
	}
	declared := connectorv1.SupportSource_SUPPORT_SOURCE_DECLARED
	out := []*connectorv1.FeatureSupport{
		f(connectorv1.Feature_FEATURE_PAGED_SEARCH, yes(search), declared, ""),
		f(connectorv1.Feature_FEATURE_RANGED_VALUES, yes(true), declared, ""),
		f(connectorv1.Feature_FEATURE_EXTENDED_DN, yes(true), declared, ""),
		f(connectorv1.Feature_FEATURE_ONE_LEVEL_SEARCH, yes(search), declared, ""),
		f(connectorv1.Feature_FEATURE_FEED_PRIME, yes(feed), declared, ""),
		// AD's initial state is a ScopedSearch, never the feed (§6).
		f(connectorv1.Feature_FEATURE_FEED_FULL_START, connectorv1.SupportState_SUPPORT_STATE_UNSUPPORTED, declared, "AD initial state is a ScopedSearch"),
		f(connectorv1.Feature_FEATURE_FEED_INCREMENTAL_VALUES, yes(feed), declared, ""),
		f(connectorv1.Feature_FEATURE_PER_DC_READ, yes(perDC), declared, ""),
	}
	if feed {
		// Whether the bound identity sees tombstones cannot be checked without a side effect (§6.5).
		out = append(out, f(connectorv1.Feature_FEATURE_FEED_DELETIONS, connectorv1.SupportState_SUPPORT_STATE_UNVERIFIED, declared, "visibility of tombstones depends on the ACLs of Deleted Objects; the reconcile pass stays mandatory"))
	} else {
		out = append(out, f(connectorv1.Feature_FEATURE_FEED_DELETIONS, connectorv1.SupportState_SUPPORT_STATE_UNSUPPORTED, declared, ""))
	}
	switch fs.RecycleBin {
	case ad.TriTrue:
		out = append(out, f(connectorv1.Feature_FEATURE_RECYCLE_BIN, connectorv1.SupportState_SUPPORT_STATE_SUPPORTED, connectorv1.SupportSource_SUPPORT_SOURCE_PROBED, ""))
	case ad.TriFalse:
		out = append(out, f(connectorv1.Feature_FEATURE_RECYCLE_BIN, connectorv1.SupportState_SUPPORT_STATE_UNSUPPORTED, connectorv1.SupportSource_SUPPORT_SOURCE_PROBED, "optional feature not enabled"))
	default:
		out = append(out, f(connectorv1.Feature_FEATURE_RECYCLE_BIN, connectorv1.SupportState_SUPPORT_STATE_UNVERIFIED, connectorv1.SupportSource_SUPPORT_SOURCE_ASSUMED, "the directory did not say"))
	}
	return out
}

// probeDCs reads every DC of the list: the bound one on the bound session, the others on a session
// to that host only. A DC that cannot be probed is listed with reachable = false and its error;
// nothing is dropped (§4).
func (h *Handler) probeDCs(ctx context.Context, dd provider.DetailDescriber, list []provider.DC, bound *connectorv1.DcIdentity, domain *ad.NamingContext) []*connectorv1.DomainControllerInfo {
	out := make([]*connectorv1.DomainControllerInfo, len(list))
	sem := make(chan struct{}, dcProbeParallel)
	var wg sync.WaitGroup
	for i := range list {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			out[i] = h.probeDC(ctx, dd, list[i], bound, domain)
		}()
	}
	wg.Wait()
	return out
}

func (h *Handler) probeDC(ctx context.Context, dd provider.DetailDescriber, dc provider.DC, bound *connectorv1.DcIdentity, domain *ad.NamingContext) *connectorv1.DomainControllerInfo {
	info := &connectorv1.DomainControllerInfo{
		Identity:     &connectorv1.DcIdentity{DsaGuid: provider.GUIDToWire(dc.DSAGUID), DnsHostname: dc.Host, Site: dc.Site},
		DomainNcGuid: provider.GUIDToWire(domain.GUID),
	}
	if dc.RODCKnown {
		info.IsRodc = triState(triFromBool(dc.RODC))
	}
	isBound := proto.Equal(info.Identity.DsaGuid, bound.GetDsaGuid())
	host := dc.Host
	if isBound {
		host = ""
	} else if host == "" {
		info.Error = dcError(connectorv1.DcFailure_DC_FAILURE_DNS, info.Identity)
		return info
	}
	pctx, cancel := context.WithTimeout(ctx, dcProbeTimeout)
	defer cancel()
	f, err := dd.DCFacts(pctx, host, domain.Head)
	if err != nil {
		info.Error = dcError(classifyFailure(err), info.Identity)
		return info
	}
	// The answering DC must be the listed one: a stale or poisoned name that reaches another DC must
	// not lend it this entry's reachability, invocation id, site or PDC role (never a silent switch).
	if f == nil || provider.GUIDToWire(f.Identity.DSAGUID) == nil || !proto.Equal(provider.GUIDToWire(f.Identity.DSAGUID), info.Identity.DsaGuid) {
		info.Error = dcError(connectorv1.DcFailure_DC_FAILURE_NOT_SUITABLE, info.Identity)
		return info
	}
	received := h.now()
	info.Reachable = true
	info.Identity.InvocationId = provider.GUIDToWire(f.Identity.InvocationID)
	if f.Identity.DNSHostName != "" {
		info.Identity.DnsHostname = f.Identity.DNSHostName
	}
	if f.Identity.Site != "" {
		info.Identity.Site = f.Identity.Site
	}
	info.IsGlobalCatalog = triState(f.GlobalCatalog)
	info.IsPdcEmulator = triState(f.PDC)
	if f.HasFunctionality {
		v := f.Functionality
		info.DomainControllerFunctionality = &v
	}
	if f.HighestCommittedUSN > 0 {
		v := uint64(f.HighestCommittedUSN)
		info.HighestCommittedUsn = &v
	}
	info.Observed = &connectorv1.Observation{Dc: info.Identity, ReceivedAt: timestamppb.New(received)}
	if !f.DCTime.IsZero() {
		info.Observed.DcTime = timestamppb.New(f.DCTime)
		skew := f.DCTime.Sub(received).Milliseconds()
		info.ClockSkewMs = &skew
	}
	info.Features = dcFeatures(f, info.IsRodc)
	return info
}

// dcFeatures are the features this DC can serve: an RODC is not a feed source.
func dcFeatures(f *ad.DCFacts, rodc connectorv1.TriState) []connectorv1.Feature {
	fs := []connectorv1.Feature{connectorv1.Feature_FEATURE_PAGED_SEARCH, connectorv1.Feature_FEATURE_RANGED_VALUES,
		connectorv1.Feature_FEATURE_EXTENDED_DN, connectorv1.Feature_FEATURE_ONE_LEVEL_SEARCH, connectorv1.Feature_FEATURE_PER_DC_READ}
	if rodc != connectorv1.TriState_TRI_STATE_TRUE && f.SupportsDirSync {
		fs = append(fs, connectorv1.Feature_FEATURE_FEED_PRIME, connectorv1.Feature_FEATURE_FEED_INCREMENTAL_VALUES)
		if f.SupportsShowDeleted {
			fs = append(fs, connectorv1.Feature_FEATURE_FEED_DELETIONS)
		}
	}
	return fs
}

func dcError(f connectorv1.DcFailure, dc *connectorv1.DcIdentity) *connectorv1.ConnectorError {
	r := refusal.New(connectorv1.ErrorCode_ERROR_CODE_UNREACHABLE_DC, connectorv1.RetryAdvice_RETRY_ADVICE_OTHER_DC, "", "domain controller unreachable")
	r.Err.Dc = proto.Clone(dc).(*connectorv1.DcIdentity)
	r.Err.Details = &connectorv1.ConnectorError_Unreachable{Unreachable: &connectorv1.UnreachableDetails{
		Attempts: []*connectorv1.DcAttempt{{DnsHostname: dc.GetDnsHostname(), Failure: f}}}}
	return r.Err
}

// classifyFailure names why a DC could not be used, from the type of the error chain only.
func classifyFailure(err error) connectorv1.DcFailure {
	var (
		dnsErr  *net.DNSError
		netErr  net.Error
		unknown x509.UnknownAuthorityError
		host    x509.HostnameError
		inval   x509.CertificateInvalidError
		verify  *tls.CertificateVerificationError
		hdr     tls.RecordHeaderError
	)
	switch {
	case ad.CodeOf(err) == ad.CodeBindFailed:
		return connectorv1.DcFailure_DC_FAILURE_BIND
	case errors.As(err, &dnsErr):
		return connectorv1.DcFailure_DC_FAILURE_DNS
	case errors.As(err, &unknown), errors.As(err, &host), errors.As(err, &inval), errors.As(err, &verify), errors.As(err, &hdr):
		return connectorv1.DcFailure_DC_FAILURE_TLS
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
		return connectorv1.DcFailure_DC_FAILURE_TIMEOUT
	case errors.Is(err, provider.ErrPerDCUnavailable):
		return connectorv1.DcFailure_DC_FAILURE_UNSPECIFIED
	}
	return connectorv1.DcFailure_DC_FAILURE_TCP_CONNECT
}

// health folds the DC list and the bound DC's own answer into one state with per-check results. The
// bound DC answered, so locator, TLS, bind and rootDSE are OK; clock skew and unreachable DCs degrade.
func (h *Handler) health(dcs []*connectorv1.DomainControllerInfo, bound *connectorv1.DcIdentity, haveSchema bool) (connectorv1.HealthState, []*connectorv1.HealthCheck) {
	ok, degraded := connectorv1.HealthState_HEALTH_STATE_OK, connectorv1.HealthState_HEALTH_STATE_DEGRADED
	checks := []*connectorv1.HealthCheck{
		{Kind: connectorv1.HealthCheckKind_HEALTH_CHECK_KIND_TLS, State: ok},
		{Kind: connectorv1.HealthCheckKind_HEALTH_CHECK_KIND_BIND, State: ok},
		{Kind: connectorv1.HealthCheckKind_HEALTH_CHECK_KIND_ROOT_DSE, State: ok},
	}
	state := ok
	locator := &connectorv1.HealthCheck{Kind: connectorv1.HealthCheckKind_HEALTH_CHECK_KIND_DC_LOCATOR, State: ok}
	for _, dc := range dcs {
		if !dc.GetReachable() {
			locator.State, state = degraded, degraded
			if locator.Error == nil {
				locator.Error = dc.GetError()
			}
		}
		if proto.Equal(dc.GetIdentity().GetDsaGuid(), bound.GetDsaGuid()) && dc.ClockSkewMs != nil {
			c := &connectorv1.HealthCheck{Kind: connectorv1.HealthCheckKind_HEALTH_CHECK_KIND_CLOCK_SKEW, State: ok}
			if s := time.Duration(dc.GetClockSkewMs()) * time.Millisecond; s > maxClockSkew || s < -maxClockSkew {
				c.State, state = degraded, degraded
			}
			checks = append(checks, c)
		}
	}
	checks = append([]*connectorv1.HealthCheck{locator}, checks...)
	if haveSchema {
		checks = append(checks, &connectorv1.HealthCheck{Kind: connectorv1.HealthCheckKind_HEALTH_CHECK_KIND_SCHEMA, State: ok})
	}
	return state, checks
}

func (h *Handler) cacheDescribe(r *connectorv1.DescribeResponse) {
	h.descMu.Lock()
	defer h.descMu.Unlock()
	h.lastDescribe = proto.Clone(r).(*connectorv1.DescribeResponse)
}

// unreachableDescribe is CC-DESC-05. With an earlier answer it returns that answer, marked
// UNAVAILABLE, every DC unreachable with its error and described_at left at the time it was true;
// without one it is UNREACHABLE_DC with an attempt per configured DC and the cause of each.
func (h *Handler) unreachableDescribe(ctx context.Context, cause error) (*connectorv1.DescribeResponse, error) {
	attempts := h.attempts(ctx, cause)
	h.descMu.Lock()
	last := h.lastDescribe
	h.descMu.Unlock()
	if last == nil {
		r := refuse(connectorv1.ErrorCode_ERROR_CODE_UNREACHABLE_DC, connectorv1.RetryAdvice_RETRY_ADVICE_AFTER_REPLAN, "domain controller unreachable").(*refusal.Refusal)
		r.Err.Details = &connectorv1.ConnectorError_Unreachable{Unreachable: &connectorv1.UnreachableDetails{Attempts: attempts}}
		return nil, r
	}
	out := proto.Clone(last).(*connectorv1.DescribeResponse)
	out.Health = connectorv1.HealthState_HEALTH_STATE_UNAVAILABLE
	byHost := map[string]connectorv1.DcFailure{}
	for _, a := range attempts {
		byHost[a.GetDnsHostname()] = a.GetFailure()
	}
	fail := connectorv1.DcFailure_DC_FAILURE_TCP_CONNECT
	if len(attempts) > 0 {
		fail = attempts[0].GetFailure()
	}
	for _, dc := range out.DomainControllers {
		f, ok := byHost[dc.GetIdentity().GetDnsHostname()]
		if !ok {
			f = fail
		}
		dc.Reachable = false
		dc.Error = dcError(f, dc.GetIdentity())
	}
	out.HealthChecks = []*connectorv1.HealthCheck{{Kind: connectorv1.HealthCheckKind_HEALTH_CHECK_KIND_DC_LOCATOR,
		State: connectorv1.HealthState_HEALTH_STATE_UNAVAILABLE,
		Error: dcError(fail, &connectorv1.DcIdentity{}),
	}}
	return out, nil
}

// attempts is one attempt per DC the connector knows: each configured server and each DC of the
// last answer, probed on a session to that host only when the provider can open one; otherwise the
// failure that ended the call stands for every one of them.
func (h *Handler) attempts(ctx context.Context, cause error) []*connectorv1.DcAttempt {
	var hosts []string
	seen := map[string]bool{}
	add := func(v string) {
		if v != "" && !seen[v] {
			seen[v] = true
			hosts = append(hosts, v)
		}
	}
	dd, _ := h.prov.(provider.DetailDescriber)
	if dd != nil {
		for _, s := range dd.Servers() {
			add(s)
		}
	}
	h.descMu.Lock()
	if h.lastDescribe != nil {
		for _, dc := range h.lastDescribe.DomainControllers {
			add(dc.GetIdentity().GetDnsHostname())
		}
	}
	h.descMu.Unlock()
	out := make([]*connectorv1.DcAttempt, 0, len(hosts))
	for _, host := range hosts {
		f := classifyFailure(cause)
		if dd != nil {
			pctx, cancel := context.WithTimeout(ctx, dcProbeTimeout)
			if _, err := dd.DCFacts(pctx, host, ""); err != nil && !errors.Is(err, provider.ErrPerDCUnavailable) {
				f = classifyFailure(err)
			}
			cancel()
		}
		out = append(out, &connectorv1.DcAttempt{DnsHostname: host, Failure: f})
	}
	return out
}
