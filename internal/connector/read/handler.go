package read

import (
	"context"
	"errors"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/skenzeriq/activediq/internal/connector/ad"
	"github.com/skenzeriq/activediq/internal/connector/provider"
	"github.com/skenzeriq/activediq/internal/connector/wirevalue"
	"github.com/skenzeriq/activediq/internal/directory/attr/guid"
	"github.com/skenzeriq/activediq/internal/directory/sd"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

const (
	// rangeWindow is the size of one ValueChunk, the Windows default MaxValRange.
	rangeWindow = 1500
	// maxAttributes bounds one request (the contract asks for explicit names; this is a sanity cap).
	maxAttributes = 64
	// childCountCap is the most children Read counts (§5.3a): a huge OU costs a bounded read.
	childCountCap = 1000
)

// Handler serves Read. It asserts the facets it needs at construction: a provider that is not an
// ObjectReader and DCBound (the Read header is pinned to the serving DC) leaves the group answering
// CAPABILITY_UNSUPPORTED, never a nil dereference.
type Handler struct {
	prov provider.Provider
	rd   provider.ObjectReader
	dc   provider.DCBound
	now  func() time.Time
	log  *slog.Logger
	feed feedLimits
	// ops reports the Describe rows of the other groups (the service supplies it: the provider's
	// facets and the write operation table). Nil: Describe lists only what this package knows.
	ops func() []*connectorv1.OperationSupport
	// perDC and perDomain are the ReadPerDC caps, shared by every call of the handler.
	perDC, perDomain *limiter
	// lastDescribe is the last successful Describe answer, the fallback of CC-DESC-05.
	descMu       sync.Mutex
	lastDescribe *connectorv1.DescribeResponse
}

// Option configures a Handler.
type Option func(*Handler)

// WithLog sets the logger that receives fixed-code summaries (counts only, never a directory value).
func WithLog(l *slog.Logger) Option { return func(h *Handler) { h.log = l } }

// WithOperations sets the source of the Describe operation rows.
func WithOperations(f func() []*connectorv1.OperationSupport) Option {
	return func(h *Handler) { h.ops = f }
}

// New returns the handler for one provider.
func New(p provider.Provider, opts ...Option) (*Handler, error) {
	if p == nil {
		return nil, errors.New("read: a provider is required")
	}
	h := &Handler{prov: p, now: time.Now, log: slog.Default(), feed: feedLimits{maxPages: defaultFeedPages, deadline: defaultFeedDeadline},
		perDC: &limiter{size: DefaultPerDCOps}, perDomain: &limiter{size: DefaultPerDomainOps}}
	for _, o := range opts {
		o(h)
	}
	if h.log == nil {
		h.log = slog.Default()
	}
	rd, okR := p.(provider.ObjectReader)
	dc, okD := p.(provider.DCBound)
	if okR && okD {
		h.rd, h.dc = rd, dc
	}
	return h, nil
}

// supported is true when the provider has the facets Read needs.
func (h *Handler) supported() bool { return h != nil && h.rd != nil && h.dc != nil }

func unsupportedGroup() error {
	return refuse(connectorv1.ErrorCode_ERROR_CODE_CAPABILITY_UNSUPPORTED, connectorv1.RetryAdvice_RETRY_ADVICE_NEVER, "operation not supported")
}

// Sender is the sending side of the Read stream (grpc.ServerStreamingServer satisfies it).
type Sender interface {
	Send(*connectorv1.ReadResponse) error
}

// Read implements the Read RPC. Messages are sent only after the read and, when asked for, the
// verdict have succeeded on the pinned DC, so a failed call never leaves a partial stream that
// looks like an object.
func (h *Handler) Read(ctx context.Context, req *connectorv1.ReadRequest, out Sender) error {
	if !h.supported() {
		return unsupportedGroup()
	}
	if req.GetConnection().GetConnectionId() == "" || req.GetConnection().GetDirectoryIdentity() == nil {
		return invalid("connection")
	}
	if !proto.Equal(req.GetConnection().GetDirectoryIdentity(), h.prov.Identity()) {
		return refuse(connectorv1.ErrorCode_ERROR_CODE_DIRECTORY_IDENTITY_MISMATCH, connectorv1.RetryAdvice_RETRY_ADVICE_NEVER, "directory identity mismatch")
	}
	id, err := provider.GUIDFromWire(req.GetGuid())
	if err != nil {
		return invalid("guid")
	}
	attrs := req.GetAttributes()
	if len(attrs) == 0 || len(attrs) > maxAttributes {
		return invalid("attributes")
	}
	// Canonicalise once: the SD hold, the DC request and the answer filter all work on the schema
	// names, so an OID spelling can neither pass the hold nor be dropped from the answer.
	canon := make([]string, 0, len(attrs))
	for _, a := range attrs {
		c, err := h.rd.CanonicalAttr(a)
		if err != nil {
			return mapAD(err, nil)
		}
		canon = append(canon, c)
	}
	attrs = canon
	for _, a := range attrs {
		if strings.EqualFold(a, "nTSecurityDescriptor") { // held for T-0118 (typed SD + SD-flags control)
			return refuse(connectorv1.ErrorCode_ERROR_CODE_ATTRIBUTE_NOT_ALLOWED, connectorv1.RetryAdvice_RETRY_ADVICE_NEVER, "attribute not allowed")
		}
	}
	var pin *connectorv1.Guid
	if sel := req.GetDc(); sel != nil && sel.PinnedDsaGuid != nil {
		pin = sel.PinnedDsaGuid
		if _, err := provider.GUIDFromWire(pin); err != nil {
			return invalid("dc.pinned_dsa_guid")
		}
	}

	if req.GetPinRequired() && pin == nil {
		return invalid("dc.pinned_dsa_guid") // R-CONN-PIN: a pinned read is never served by a DC the connector picks
	}

	before, err := h.bound(ctx, pin)
	if err != nil {
		return err
	}
	var counter provider.ChildCounter
	if req.GetIncludeChildCount() {
		var ok bool
		if counter, ok = h.prov.(provider.ChildCounter); !ok {
			return refuse(connectorv1.ErrorCode_ERROR_CODE_CAPABILITY_UNSUPPORTED, connectorv1.RetryAdvice_RETRY_ADVICE_NEVER, "child count not supported")
		}
	}
	wire := withInstanceType(attrs)
	if counter != nil {
		wire = withAttr(wire, "objectClass") // the class gate below; build drops it unless asked
	}
	e, err := h.rd.Read(ctx, id, wire, int(req.GetMaxValuesPerAttribute()))
	if err != nil {
		return mapAD(err, before)
	}
	got, err := e.GUID()
	if err != nil || got != id {
		return refuse(connectorv1.ErrorCode_ERROR_CODE_PROVIDER_FAILURE, connectorv1.RetryAdvice_RETRY_ADVICE_NEVER, "directory returned another object")
	}
	var parent *connectorv1.Guid
	if pg, ok, err := h.rd.Parent(ctx, e); err != nil {
		if ad.CodeOf(err) == ad.CodeObjectNotFound {
			err = errors.New("parent not found") // not OBJECT_NOT_FOUND: the requested object exists
		}
		return mapAD(err, before)
	} else if ok {
		parent = provider.GUIDToWire(pg)
	}
	var count *connectorv1.ChildCount
	if counter != nil {
		if !containerClass(e) {
			return classNotAllowed()
		}
		n, capped, err := counter.CountChildren(ctx, id, childCountCap)
		if err != nil {
			return mapAD(err, before)
		}
		count = &connectorv1.ChildCount{Count: n, Capped: capped}
	}
	var verdict *connectorv1.Tier0Verdict
	if req.GetIncludeTier0() {
		v, err := h.prov.Classify(ctx, id, nil)
		if err != nil {
			// An undecidable classification is an error, never tier0 = false.
			return refuse(connectorv1.ErrorCode_ERROR_CODE_PROVIDER_FAILURE, connectorv1.RetryAdvice_RETRY_ADVICE_AFTER_REPLAN, "tier0 classification failed")
		}
		verdict = &connectorv1.Tier0Verdict{Tier0: v.Tier0, Basis: sortedBasis(v.Bases)}
		if !v.Tier0 {
			verdict.Basis = nil
		}
	}
	var pcv *connectorv1.PasswordChangeVerdict
	if req.GetIncludePasswordChange() {
		pcv = h.passwordChange(ctx, id)
	}
	// The DC after the read and the classification must be the DC before them (and the pin).
	after, err := h.bound(ctx, pin)
	if err != nil {
		return err
	}
	if !proto.Equal(before.GetDsaGuid(), after.GetDsaGuid()) {
		return dcSwitchRefusal(after)
	}

	entry, tails, err := h.build(e, id, parent, attrs, false)
	if err != nil {
		return refuse(connectorv1.ErrorCode_ERROR_CODE_PROVIDER_FAILURE, connectorv1.RetryAdvice_RETRY_ADVICE_NEVER, "attribute could not be decoded")
	}
	obs := &connectorv1.Observation{Dc: after, ReceivedAt: timestamppb.New(h.now())}
	if err := out.Send(&connectorv1.ReadResponse{Event: &connectorv1.ReadResponse_Header{
		Header: &connectorv1.ReadHeader{Entry: entry, Observed: obs, Tier0: verdict, ChildCount: count, PasswordChange: pcv}}}); err != nil {
		return err
	}
	for _, c := range tails {
		if err := out.Send(&connectorv1.ReadResponse{Event: &connectorv1.ReadResponse_Chunk{Chunk: c}}); err != nil {
			return err
		}
	}
	return out.Send(&connectorv1.ReadResponse{Event: &connectorv1.ReadResponse_Completed{
		Completed: &connectorv1.ReadCompleted{TruncatedAttributes: truncated(e)}}})
}

// bound returns the bound DC and, when a pin is given, fails unless it is that DC.
func (h *Handler) bound(ctx context.Context, pin *connectorv1.Guid) (*connectorv1.DcIdentity, error) {
	dc, err := h.dc.BoundDC(ctx)
	if err != nil || dc == nil {
		return nil, identityRefusal(ctx, err)
	}
	if pin != nil && !proto.Equal(dc.GetDsaGuid(), pin) {
		return nil, pinRefusal(dc)
	}
	return dc, nil
}

// withInstanceType adds instanceType to the requested names: the parent decision needs it, and
// build drops it again unless the caller asked for it.
func withInstanceType(attrs []string) []string { return withAttr(attrs, "instanceType") }

func withAttr(attrs []string, name string) []string {
	out := append([]string(nil), attrs...)
	for _, a := range out {
		if strings.EqualFold(a, name) {
			return out
		}
	}
	return append(out, name)
}

// containerClass reports whether the object's most specific class (the last objectClass value) is
// one whose children Read may count: organizationalUnit or container (§5.3a).
func containerClass(e *ad.Entry) bool {
	vals := e.Strings("objectClass")
	if len(vals) == 0 {
		return false
	}
	c := vals[len(vals)-1]
	return strings.EqualFold(c, "organizationalUnit") || strings.EqualFold(c, "container")
}

func sortedBasis(in []connectorv1.Tier0Basis) []connectorv1.Tier0Basis {
	seen := map[connectorv1.Tier0Basis]bool{}
	var out []connectorv1.Tier0Basis
	for _, b := range in {
		if !seen[b] {
			seen[b] = true
			out = append(out, b)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func truncated(e *ad.Entry) []string {
	out := append([]string(nil), e.Truncated...)
	sort.Strings(out)
	return out
}

// build turns the entry into the header entry plus the chunks that follow it. An attribute with
// more than rangeWindow values carries its first range in the header (complete = false) and the
// rest as in-order chunks, the last marked terminal.
func (h *Handler) build(e *ad.Entry, id guid.GUID, parent *connectorv1.Guid, asked []string, fillAbsent bool) (*connectorv1.DirectoryEntry, []*connectorv1.ValueChunk, error) {
	out := &connectorv1.DirectoryEntry{ObjectGuid: provider.GUIDToWire(id), ParentGuid: parent,
		Dn: &connectorv1.DnValue{DisplayDn: e.DN}}
	var tails []*connectorv1.ValueChunk
	want := map[string]bool{}
	for _, a := range asked {
		want[strings.ToLower(a)] = true
	}
	for _, key := range e.Names() {
		name, lo, hi, star, ranged := key, 0, 0, false, false
		if b, l, h, st, ok := ad.SplitRange(key); ok {
			name, lo, hi, star, ranged = strings.ToLower(b), l, h, st, true
		}
		if name == "objectguid" || !want[name] {
			continue
		}
		raw := e.Raw(key)
		vals := make([]*connectorv1.AttributeValue, 0, len(raw))
		for _, r := range raw {
			v, err := h.value(name, r)
			if err != nil {
				return nil, nil, err
			}
			vals = append(vals, v)
		}
		at := &connectorv1.Attribute{Name: name, Complete: true}
		if ranged {
			// The DC answered with a slice of the attribute: never complete unless it is the whole
			// run from value 0 to the end.
			at.Values = vals
			if !(star && lo == 0) {
				end := hi
				if star {
					end = lo + len(vals) - 1
				}
				at.Complete = false
				at.Range = &connectorv1.ValueRange{Start: uint32(lo), End: uint32(max(end, lo))}
			}
		} else if len(vals) > rangeWindow {
			at.Values, at.Complete = vals[:rangeWindow], false
			at.Range = &connectorv1.ValueRange{Start: 0, End: rangeWindow - 1}
			for start := rangeWindow; start < len(vals); start += rangeWindow {
				end := min(start+rangeWindow, len(vals))
				tails = append(tails, &connectorv1.ValueChunk{Attribute: name, Values: vals[start:end],
					Range: &connectorv1.ValueRange{Start: uint32(start), End: uint32(end - 1), Terminal: end == len(vals)}})
			}
		} else {
			at.Values = vals
		}
		out.Attributes = append(out.Attributes, at)
	}
	if fillAbsent {
		// Read-and-empty: the DC omits an attribute with no value, but it omits a denied one just as
		// silently. Only attributes in readEmptyOK (ordinarily readable, never confidential) are
		// claimed empty; every other omission stays "not read".
		for _, a := range asked {
			n := strings.ToLower(a)
			if n == "objectguid" || e.Has(n) || !readEmptyOK[n] || e.HasRanged(n) {
				continue
			}
			out.Attributes = append(out.Attributes, &connectorv1.Attribute{Name: n, Complete: true})
		}
	}
	return out, tails, nil
}

// value decodes one raw value by the attribute's schema syntax (wirevalue.Of).
func (h *Handler) value(name string, raw []byte) (*connectorv1.AttributeValue, error) {
	syn, _ := h.rd.Syntax(name)
	return wirevalue.Of(name, syn, raw)
}

// passwordChange is the Cannot Change Password verdict of one object. A failed, withheld, malformed
// or mismatched read is NOT_CONFIRMED with a fixed error code, never an error of the call: one bad
// descriptor must not fail the object's read (T-1551). Neither the descriptor nor the directory's
// message is kept or logged.
func (h *Handler) passwordChange(ctx context.Context, id guid.GUID) *connectorv1.PasswordChangeVerdict {
	notConfirmed := func(code connectorv1.ErrorCode) *connectorv1.PasswordChangeVerdict {
		return &connectorv1.PasswordChangeVerdict{State: connectorv1.PasswordChangeState_PASSWORD_CHANGE_STATE_NOT_CONFIRMED, ErrorCode: code}
	}
	pc, ok := h.prov.(provider.PasswordChanger)
	if !ok {
		return notConfirmed(connectorv1.ErrorCode_ERROR_CODE_CAPABILITY_UNSUPPORTED)
	}
	got, state, err := pc.ReadPasswordChange(ctx, id)
	if err != nil {
		code, _, _ := classifyAD(err)
		return notConfirmed(code)
	}
	if got != id {
		return notConfirmed(connectorv1.ErrorCode_ERROR_CODE_PROVIDER_FAILURE)
	}
	var st connectorv1.PasswordChangeState
	switch state {
	case sd.PasswordChangeBlocked:
		st = connectorv1.PasswordChangeState_PASSWORD_CHANGE_STATE_BLOCKED
	case sd.PasswordChangeBlockedOneACE:
		st = connectorv1.PasswordChangeState_PASSWORD_CHANGE_STATE_BLOCKED_ONE_ACE
	case sd.PasswordChangeNoDenyACE:
		st = connectorv1.PasswordChangeState_PASSWORD_CHANGE_STATE_NO_DENY_ACE
	default:
		return notConfirmed(connectorv1.ErrorCode_ERROR_CODE_PROVIDER_FAILURE)
	}
	return &connectorv1.PasswordChangeVerdict{State: st, ObjectGuid: provider.GUIDToWire(got)}
}
