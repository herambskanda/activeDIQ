package read

import (
	"context"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/skenzeriq/activediq/internal/connector/ad"
	"github.com/skenzeriq/activediq/internal/connector/provider"
	"github.com/skenzeriq/activediq/internal/connector/refusal"
	"github.com/skenzeriq/activediq/internal/connector/replstatus"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// contractName is the contract this connector speaks (connector-contract §4).
const contractName = "activediq.connector.v1"

// contractMinor is the minor revision of the contract this connector implements (v1.4: ten
// WriteKinds, connector-contract §8.10).
const contractMinor = 4

func invalidDescribe(field string) error {
	r := refusal.New(connectorv1.ErrorCode_ERROR_CODE_INVALID_ARGUMENT, connectorv1.RetryAdvice_RETRY_ADVICE_NEVER, "", "invalid request")
	r.Err.Details = &connectorv1.ConnectorError_RejectedInput{RejectedInput: &connectorv1.RejectedInputDetails{RuleId: "InvalidDescribeRequest", Field: field}}
	return r
}

// Describe serves the connector-contract §4 sections: topology, limits, operations, features,
// forest settings, the DC list with per-DC facts, health and the schema fingerprint. Everything is
// read live on the one bound session (and, per DC, on a session to that DC only). The last
// successful answer is kept only as the fallback of CC-DESC-05: when no DC can be reached, the
// connector answers from it with health UNAVAILABLE, or with UNREACHABLE_DC when there is none.
// Every GUID is in wire order, as in Read.
func (h *Handler) Describe(ctx context.Context, req *connectorv1.DescribeRequest) (*connectorv1.DescribeResponse, error) {
	d, ok := h.prov.(provider.Describer)
	if !ok || !h.supported() {
		return nil, refuse(connectorv1.ErrorCode_ERROR_CODE_CAPABILITY_UNSUPPORTED, connectorv1.RetryAdvice_RETRY_ADVICE_NEVER, "describe not supported")
	}
	if req.GetConnection().GetConnectionId() == "" || req.GetConnection().GetDirectoryIdentity() == nil {
		return nil, invalidDescribe("connection")
	}
	if !proto.Equal(req.GetConnection().GetDirectoryIdentity(), h.prov.Identity()) {
		return nil, refuse(connectorv1.ErrorCode_ERROR_CODE_DIRECTORY_IDENTITY_MISMATCH, connectorv1.RetryAdvice_RETRY_ADVICE_NEVER, "directory identity mismatch")
	}
	out, err := h.describeLive(ctx, d)
	if err != nil {
		if ad.CodeOf(err) == ad.CodeUnreachable && ctx.Err() == nil {
			return h.unreachableDescribe(ctx, err)
		}
		return nil, err
	}
	h.cacheDescribe(out)
	return out, nil
}

func (h *Handler) describeLive(ctx context.Context, d provider.Describer) (*connectorv1.DescribeResponse, error) {
	before, err := h.dc.BoundDC(ctx)
	if err != nil || before == nil {
		if ad.CodeOf(err) == ad.CodeUnreachable {
			return nil, err
		}
		return nil, identityRefusal(ctx, err)
	}
	top, err := d.Topology(ctx)
	if err != nil {
		if ad.CodeOf(err) == ad.CodeUnreachable {
			return nil, err
		}
		return nil, mapAD(err, before)
	}
	// The topology must come from the DC it was asked of, as for Read.
	if _, err := h.bound(ctx, before.GetDsaGuid()); err != nil {
		return nil, err
	}
	out := &connectorv1.DescribeResponse{
		Contract:          contractName,
		ContractMinor:     contractMinor,
		ProviderKind:      connectorv1.ProviderKind_PROVIDER_KIND_AD,
		DirectoryIdentity: h.prov.Identity(),
		DescribedAt:       timestamppb.New(h.now()),
		Limits:            &connectorv1.Limits{MaxPageSize: top.Limits.MaxPageSize, MaxValueRange: top.Limits.MaxValueRange},
	}
	// The schema fingerprint is DescribeSchema's, computed over the same mapped attributes, so a caller
	// that holds this value knows whether its cached schema is current.
	if _, ok := h.prov.(provider.SchemaDescriber); ok {
		_, fp, err := h.loadSchema(ctx)
		if err != nil {
			return nil, mapAD(err, before)
		}
		out.SchemaFingerprint = fp
	}
	// The bound DC answered live above, so one DC is reachable. A source that cannot tell Samba from
	// Windows (or fails to) is reported as UNVERIFIED, never SUPPORTED (rule 7).
	samba := true
	if v, err := d.IsSamba(ctx); err == nil {
		samba = v
	}
	if h.ops != nil {
		out.Operations = h.ops()
	}
	out.Operations = append(out.Operations, replstatus.Capability(1, samba))
	out.Operations = h.withReadRows(out.Operations)
	var domain *ad.NamingContext
	for i := range top.NamingContexts {
		nc := top.NamingContexts[i]
		info := &connectorv1.NamingContextInfo{
			NcGuid:      provider.GUIDToWire(nc.GUID),
			Kind:        kindOf(nc.Kind),
			DnsName:     nc.DNSName,
			NetbiosName: nc.NetBIOSName,
			Head:        &connectorv1.DnValue{DisplayDn: nc.Head, Guid: provider.GUIDToWire(nc.GUID)},
		}
		if nc.HasSID {
			info.DomainSid = &connectorv1.Sid{Value: nc.DomainSID.Bytes()}
			info.Head.Sid = &connectorv1.Sid{Value: nc.DomainSID.Bytes()}
		}
		if nc.HasFunctionalLevel {
			lvl := nc.FunctionalLevel
			info.FunctionalLevel = &lvl
			if nc.Kind == ad.NCDomain {
				domain = &top.NamingContexts[i]
			}
		}
		out.NamingContexts = append(out.NamingContexts, info)
	}
	if dd, ok := h.prov.(provider.DetailDescriber); ok {
		if err := h.describeDetail(ctx, dd, out, before, domain); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func kindOf(k ad.NCKind) connectorv1.NamingContextKind {
	switch k {
	case ad.NCDomain:
		return connectorv1.NamingContextKind_NAMING_CONTEXT_KIND_DOMAIN
	case ad.NCConfiguration:
		return connectorv1.NamingContextKind_NAMING_CONTEXT_KIND_CONFIGURATION
	case ad.NCSchema:
		return connectorv1.NamingContextKind_NAMING_CONTEXT_KIND_SCHEMA
	case ad.NCApplication:
		return connectorv1.NamingContextKind_NAMING_CONTEXT_KIND_APPLICATION
	}
	return connectorv1.NamingContextKind_NAMING_CONTEXT_KIND_UNSPECIFIED
}
