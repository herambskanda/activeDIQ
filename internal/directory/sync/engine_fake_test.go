package sync_test

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"strings"
	gosync "sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// fnode is one object of the fake forest. parent 0 is the head of the naming context.
type fnode struct {
	n, parent uint64
	class     []string
	sam       string
	dn        string
	rid       uint32   // objectSid = domain SID + rid, when non-zero
	members   []uint64 // groups: member objects
	pgid      int32    // users: primaryGroupID
	badUAC    bool     // a malformed userAccountControl (a text where a number belongs)
}

// fdom is one domain NC of the fake: count nodes served by at, in stream order, so the 100k test never holds them.
type fdom struct {
	nc    uint64
	count int
	at    func(i int) fnode
	// sid is the domain SID's second sub-authority, to tell the domains apart.
	sid uint32
}

// searchRec is what one ScopedSearch call asked.
type searchRec struct {
	roots    []string
	depth    connectorv1.SearchDepth
	attrs    []string
	pageSize uint32
	pin      string
	filter   *connectorv1.Filter
	nc       string
	prescan  bool
	// listing is a reconcile listing: the objectGUID alone.
	listing bool
}

// fakeConnector is a connector client that serves a fake forest through Describe and ScopedSearch and records
// every call. It is the only part of the engine's world that is not real; directory behaviour is proved
// against Samba in the lab tests.
type fakeConnector struct {
	mu       gosync.Mutex
	doms     map[string]*fdom
	extraNCs map[string]connectorv1.NamingContextKind // configuration/schema NCs Describe also reports
	maxPage  uint32
	dsa      uint64
	// peers are other DCs of the same forest by DSA id: a request pinned to one is served from its domains
	// (its replication state), and a pin that names none of them, nor this fake's own dsa, is unavailable.
	peers map[uint64]map[string]*fdom
	// ignorePin answers from this fake's own dsa whatever the request pinned.
	ignorePin bool
	// served is the DSA that answered each search, in order.
	served []uint64

	// Faults, applied to the main pass of the named domain (the one asking for more than two attributes).
	cutAfter map[string]int // end the stream after n entries with no completion marker
	errAfter map[string]int // fail the stream after n entries with an error whose message holds a value
	// typedErr fails the main pass of the named domain, after typedAfter entries, with the contract's
	// ErrorCode in the status details (the way the connector refuses); describeErr fails Describe the same way.
	typedErr   map[string]connectorv1.ErrorCode
	typedAfter int
	// typedDC, when set, is the DSA GUID the typed refusal names as the DC that failed (a connector Refusal's
	// Err.Dc); zero names none.
	typedDC     uint64
	describeErr connectorv1.ErrorCode
	// skew is how far ahead of the connector's clock the DC's rootDSE time reads in the completion marker.
	skew time.Duration
	// The same two faults for the reconcile listing of the named domain.
	listCut map[string]int
	listErr map[string]int

	// readTruncate makes Read report member as cut off at the cap; memberReads records each member Read call.
	readTruncate bool
	memberReads  []readRec

	searches []searchRec
	// secrets are the attributes the fake's schema flags secret; a search that names one is refused, as the
	// real connector does (SECRET_ATTRIBUTE). schemaErr fails DescribeSchema.
	secrets   []string
	schemaErr error
	describe  int
	// reads are the per-object Read requests (the password-change verdicts); pwStates and pwFaults
	// shape the answer per object GUID text.
	reads    []*connectorv1.ReadRequest
	pwStates map[string]connectorv1.PasswordChangeState
	pwFaults map[string]pwFault
	// onEntries is called for every batch the fake sends (the memory test samples the heap there).
	onBatch func()
	// onBatchCtx is onBatch with the search's context, for a test that holds a batch until the run is stopped.
	onBatchCtx func(context.Context)
	// inFlight/peakReads track the concurrent per-object reads; readDelay holds each one so they overlap.
	inFlight, peakReads atomic.Int32
	readDelay           time.Duration
}

const leakSentinel = "SENTINEL-CN=secret,OU=hidden,DC=leak"

func newFake(doms ...*fdom) *fakeConnector {
	f := &fakeConnector{doms: map[string]*fdom{}, extraNCs: map[string]connectorv1.NamingContextKind{},
		cutAfter: map[string]int{}, errAfter: map[string]int{}, typedErr: map[string]connectorv1.ErrorCode{},
		listCut: map[string]int{}, listErr: map[string]int{}, maxPage: 1000, dsa: 0xd5a}
	for _, d := range doms {
		f.doms[gtext(d.nc)] = d
	}
	return f
}

func (f *fakeConnector) calls() (searches []searchRec, describes int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]searchRec(nil), f.searches...), f.describe
}

func (f *fakeConnector) Describe(_ context.Context, _ *connectorv1.DescribeRequest, _ ...grpc.CallOption) (*connectorv1.DescribeResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.describe++
	if f.describeErr != connectorv1.ErrorCode_ERROR_CODE_UNSPECIFIED {
		return nil, typedStatus(f.describeErr, 0)
	}
	out := &connectorv1.DescribeResponse{Limits: &connectorv1.Limits{MaxPageSize: f.maxPage}}
	for _, d := range f.doms {
		out.NamingContexts = append(out.NamingContexts, &connectorv1.NamingContextInfo{NcGuid: gid(d.nc), Kind: connectorv1.NamingContextKind_NAMING_CONTEXT_KIND_DOMAIN})
	}
	for text, k := range f.extraNCs {
		g := mustWire(text)
		out.NamingContexts = append(out.NamingContexts, &connectorv1.NamingContextInfo{NcGuid: g, Kind: k})
	}
	return out, nil
}

func mustWire(text string) *connectorv1.Guid {
	b, err := hex.DecodeString(strings.ReplaceAll(text, "-", ""))
	if err != nil || len(b) != 16 {
		panic("bad guid text " + text)
	}
	return &connectorv1.Guid{Value: b}
}

type fschema struct {
	grpc.ClientStream
	msgs []*connectorv1.DescribeSchemaResponse
}

func (s *fschema) Recv() (*connectorv1.DescribeSchemaResponse, error) {
	if len(s.msgs) == 0 {
		return nil, io.EOF
	}
	m := s.msgs[0]
	s.msgs = s.msgs[1:]
	return m, nil
}

func (f *fakeConnector) DescribeSchema(_ context.Context, _ *connectorv1.DescribeSchemaRequest, _ ...grpc.CallOption) (grpc.ServerStreamingClient[connectorv1.DescribeSchemaResponse], error) {
	if f.schemaErr != nil {
		return nil, f.schemaErr
	}
	first := &connectorv1.DescribeSchemaResponse{Attributes: []*connectorv1.AttributeSchema{{LdapDisplayName: "cn"}, {LdapDisplayName: "objectClass"}}}
	last := &connectorv1.DescribeSchemaResponse{Last: true}
	for _, n := range f.secrets {
		last.Attributes = append(last.Attributes, &connectorv1.AttributeSchema{LdapDisplayName: n, Secret: true})
	}
	return &fschema{msgs: []*connectorv1.DescribeSchemaResponse{first, last}}, nil
}

func (f *fakeConnector) ScopedSearch(ctx context.Context, req *connectorv1.ScopedSearchRequest, _ ...grpc.CallOption) (grpc.ServerStreamingClient[connectorv1.ScopedSearchResponse], error) {
	rec := searchRec{depth: req.GetDepth(), attrs: req.GetAttributes(), pageSize: req.GetPageSize(), filter: req.GetFilter()}
	for _, r := range req.GetRoots() {
		rec.roots = append(rec.roots, textOfWire(r.GetGuid()))
	}
	if p := req.GetDc().GetPinnedDsaGuid(); p != nil {
		rec.pin = textOfWire(p)
	}
	rec.listing = len(rec.attrs) == 1 && strings.EqualFold(rec.attrs[0], "objectGUID")
	rec.prescan = len(rec.attrs) <= 2 && !rec.listing
	f.mu.Lock()
	f.searches = append(f.searches, rec)
	f.mu.Unlock()
	for _, a := range rec.attrs {
		for _, sec := range f.secrets {
			if strings.EqualFold(a, sec) {
				return nil, status.Error(codes.PermissionDenied, "SECRET_ATTRIBUTE")
			}
		}
	}
	if len(rec.roots) != 1 {
		return nil, status.Error(codes.InvalidArgument, "roots")
	}
	rec.nc = rec.roots[0]
	doms, dsa := f.doms, f.dsa
	if p := rec.pin; p != "" && !f.ignorePin {
		switch {
		case p == gtext(f.dsa):
		default:
			found := false
			for id, pd := range f.peers {
				if p == gtext(id) {
					doms, dsa, found = pd, id, true
				}
			}
			if !found {
				return nil, status.Error(codes.Unavailable, "pinned dc unreachable")
			}
		}
	}
	f.mu.Lock()
	f.served = append(f.served, dsa)
	f.mu.Unlock()
	d := doms[rec.nc]
	if d == nil {
		return nil, status.Error(codes.NotFound, "no such root")
	}
	s := &fstream{ctx: ctx, f: f, d: d, dsa: dsa, rec: rec, want: map[string]bool{}}
	for _, a := range rec.attrs {
		s.want[strings.ToLower(a)] = true
	}
	if rec.listing {
		if n, ok := f.listCut[rec.nc]; ok {
			s.limit, s.mode = n, "cut"
		}
		if n, ok := f.listErr[rec.nc]; ok {
			s.limit, s.mode = n, "err"
		}
	}
	if !rec.prescan && !rec.listing {
		if n, ok := f.cutAfter[rec.nc]; ok {
			s.limit, s.mode = n, "cut"
		}
		if n, ok := f.errAfter[rec.nc]; ok {
			s.limit, s.mode = n, "err"
		}
		if code, ok := f.typedErr[rec.nc]; ok {
			s.limit, s.mode, s.code, s.dc = f.typedAfter, "typed", code, f.typedDC
		}
	}
	return s, nil
}

func textOfWire(g *connectorv1.Guid) string {
	b := g.GetValue()
	if len(b) != 16 {
		return ""
	}
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

type fstream struct {
	grpc.ClientStream
	ctx   context.Context
	f     *fakeConnector
	d     *fdom
	dsa   uint64
	rec   searchRec
	want  map[string]bool
	pos   int
	stage int // 0 entries, 1 root completed, 2 completed, 3 done
	limit int
	mode  string
	code  connectorv1.ErrorCode
	dc    uint64
}

// typedStatus is a connector refusal as the wire carries it: a gRPC status whose details hold the
// contract's ConnectorError, with a message that holds a directory value the engine must never keep.
func typedStatus(code connectorv1.ErrorCode, dc uint64) error {
	st := status.New(codes.Unavailable, "refused: "+leakSentinel)
	ce := &connectorv1.ConnectorError{Code: code, Message: leakSentinel}
	if dc != 0 {
		ce.Dc = &connectorv1.DcIdentity{DsaGuid: gid(dc)}
	}
	d, err := st.WithDetails(ce)
	if err != nil {
		panic(err)
	}
	return d.Err()
}

const fakeBatch = 200

func (s *fstream) Recv() (*connectorv1.ScopedSearchResponse, error) {
	switch s.stage {
	case 0:
		end := min(s.pos+fakeBatch, s.d.count)
		if s.mode != "" {
			end = min(end, s.limit)
		}
		if s.pos >= end {
			if s.mode == "cut" {
				return nil, io.EOF
			}
			if s.mode == "typed" {
				return nil, typedStatus(s.code, s.dc)
			}
			if s.mode == "err" {
				return nil, status.Error(codes.Unavailable, "dc down: "+leakSentinel)
			}
			s.stage = 1
			return s.Recv()
		}
		b := &connectorv1.SearchBatch{}
		for ; s.pos < end; s.pos++ {
			b.Entries = append(b.Entries, s.entry(s.d.at(s.pos)))
		}
		if s.f.onBatch != nil {
			s.f.onBatch()
		}
		if s.f.onBatchCtx != nil {
			s.f.onBatchCtx(s.ctx)
		}
		return &connectorv1.ScopedSearchResponse{Event: &connectorv1.ScopedSearchResponse_Batch{Batch: b}}, nil
	case 1:
		s.stage = 2
		return &connectorv1.ScopedSearchResponse{Event: &connectorv1.ScopedSearchResponse_RootCompleted{RootCompleted: &connectorv1.RootCompleted{Root: gid(s.d.nc)}}}, nil
	case 2:
		s.stage = 3
		recv := time.Now().UTC().Truncate(time.Millisecond)
		return &connectorv1.ScopedSearchResponse{Event: &connectorv1.ScopedSearchResponse_Completed{Completed: &connectorv1.SearchCompleted{
			Observed: &connectorv1.Observation{Dc: &connectorv1.DcIdentity{DsaGuid: gid(s.dsa)},
				ReceivedAt: timestamppb.New(recv), DcTime: timestamppb.New(recv.Add(s.f.skew))}}}}, nil
	}
	return nil, io.EOF
}

func (s *fstream) CloseSend() error { return nil }

func (s *fstream) domSID(rid uint32) *connectorv1.Sid {
	b := domSID(rid).Value
	b[8+4*2] = byte(s.d.sid) // the domain's own second sub-authority
	return &connectorv1.Sid{Value: b}
}

// entry builds the directory entry of a node with only the attributes the request named, the way the
// connector does (an attribute with no value is omitted).
func (s *fstream) entry(n fnode) *connectorv1.DirectoryEntry {
	var as attrs
	if s.want["objectclass"] {
		as = as.classes(n.class...)
	}
	if s.want["samaccountname"] && n.sam != "" {
		as = as.with("sAMAccountName", txt(n.sam))
	}
	if s.want["objectsid"] && n.rid != 0 {
		as = as.with("objectSid", sidv(s.domSID(n.rid)))
	}
	if s.want["primarygroupid"] && n.pgid != 0 {
		as = as.with("primaryGroupID", i32(n.pgid))
	}
	if s.want["useraccountcontrol"] && n.class[len(n.class)-1] == "user" {
		if n.badUAC {
			as = as.with("userAccountControl", txt("not-a-number"))
		} else {
			as = as.with("userAccountControl", i32(512))
		}
	}
	if s.want["member"] && len(n.members) > 0 {
		vs := memberValues(n.members)
		if len(vs) > rangeWindow { // the DC answers member;range=0-1499 and the search never follows it
			as = append(as, &connectorv1.Attribute{Name: "member", Values: vs[:rangeWindow],
				Range: &connectorv1.ValueRange{Start: 0, End: rangeWindow - 1}})
		} else {
			as = as.with("member", vs...)
		}
	}
	if n.parent == 0 && n.class[len(n.class)-1] == "domainDNS" {
		// The domain head carries the policy inputs, as the connector returns them: 30 minutes (negative
		// 100 ns ticks), "never expires", 14 days.
		if s.want["lockoutduration"] {
			as = as.with("lockoutDuration", &connectorv1.AttributeValue{Value: &connectorv1.AttributeValue_Int64Value{Int64Value: -1800 * 10_000_000}})
		}
		if s.want["maxpwdage"] {
			as = as.with("maxPwdAge", &connectorv1.AttributeValue{Value: &connectorv1.AttributeValue_Int64Value{Int64Value: -9223372036854775808}})
		}
		if s.want["msds-logontimesyncinterval"] {
			as = as.with("msDS-LogonTimeSyncInterval", i32(14))
		}
		if s.want["msds-behavior-version"] {
			as = as.with("msDS-Behavior-Version", i32(7))
		}
	}
	var parent *connectorv1.Guid
	if n.parent != 0 {
		parent = gid(n.parent)
	}
	return entry(n.n, n.dn, parent, as)
}

const rangeWindow = 1500

// readRec is what one Read call asked.
type readRec struct {
	guid  string
	attrs []string
	pin   string
	max   uint32
}

func memberValues(ms []uint64) []*connectorv1.AttributeValue {
	vs := make([]*connectorv1.AttributeValue, len(ms))
	for i, m := range ms {
		vs[i] = dnv(fmt.Sprintf("CN=m%d,DC=x", m), gid(m))
	}
	return vs
}

// readMembers serves one object's member attribute the way the connector does: the first window in the header
// (complete = false when more follow) and the rest as ValueChunk messages ending in a terminal range.
func (f *fakeConnector) readMembers(_ context.Context, req *connectorv1.ReadRequest, _ ...grpc.CallOption) (grpc.ServerStreamingClient[connectorv1.ReadResponse], error) {
	f.mu.Lock()
	f.memberReads = append(f.memberReads, readRec{guid: textOfWire(req.GetGuid()), attrs: req.GetAttributes(), pin: textOfWire(req.GetDc().GetPinnedDsaGuid()), max: req.GetMaxValuesPerAttribute()})
	f.mu.Unlock()
	var n *fnode
	for _, d := range f.doms {
		for i := 0; i < d.count; i++ {
			if x := d.at(i); textOfWire(req.GetGuid()) == gtext(x.n) {
				n = &x
			}
		}
	}
	if n == nil {
		return nil, status.Error(codes.NotFound, "no such object")
	}
	vs := memberValues(n.members)
	hdr := &connectorv1.DirectoryEntry{ObjectGuid: req.GetGuid()}
	var out []*connectorv1.ReadResponse
	if len(vs) > 0 {
		at := &connectorv1.Attribute{Name: "member", Values: vs, Complete: true}
		if len(vs) > rangeWindow {
			at.Values, at.Complete = vs[:rangeWindow], false
			at.Range = &connectorv1.ValueRange{Start: 0, End: rangeWindow - 1}
		}
		hdr.Attributes = []*connectorv1.Attribute{at}
	}
	out = append(out, &connectorv1.ReadResponse{Event: &connectorv1.ReadResponse_Header{Header: &connectorv1.ReadHeader{Entry: hdr}}})
	for st := rangeWindow; st < len(vs); st += rangeWindow {
		end := min(st+rangeWindow, len(vs))
		out = append(out, &connectorv1.ReadResponse{Event: &connectorv1.ReadResponse_Chunk{Chunk: &connectorv1.ValueChunk{
			Attribute: "member", Values: vs[st:end], Range: &connectorv1.ValueRange{Start: uint32(st), End: uint32(end - 1), Terminal: end == len(vs)}}}})
	}
	done := &connectorv1.ReadCompleted{}
	if f.readTruncate {
		done.TruncatedAttributes = []string{"member"}
	}
	out = append(out, &connectorv1.ReadResponse{Event: &connectorv1.ReadResponse_Completed{Completed: done}})
	return &readStream{msgs: out}, nil
}

// pwFault is how the fake answers the include_password_change Read of one object.
type pwFault string

const (
	pwErr       pwFault = "err"        // the call fails with a status whose message holds a value
	pwMismatch  pwFault = "mismatch"   // a verdict naming another object
	pwNoVerdict pwFault = "no_verdict" // a header without the verdict
	pwCoded     pwFault = "coded"      // NOT_CONFIRMED with an error code
	pwNoGUID    pwFault = "no_guid"    // a definite state with no object GUID
)

// Read serves the per-object read that carries the Cannot Change Password verdict. Without a fault the
// object is NO_DENY_ACE unless pwStates names another state.
func (f *fakeConnector) Read(_ context.Context, req *connectorv1.ReadRequest, _ ...grpc.CallOption) (grpc.ServerStreamingClient[connectorv1.ReadResponse], error) {
	if !req.GetIncludePasswordChange() {
		return f.readMembers(context.Background(), req)
	}
	n := f.inFlight.Add(1)
	defer f.inFlight.Add(-1)
	for p := f.peakReads.Load(); n > p && !f.peakReads.CompareAndSwap(p, n); p = f.peakReads.Load() {
	}
	if f.readDelay > 0 {
		time.Sleep(f.readDelay)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.reads) < 10_000 { // the memory test reads 100k users: the fake must not be what grows
		f.reads = append(f.reads, req)
	}
	id := textOfWire(req.GetGuid())
	hdr := &connectorv1.ReadHeader{}
	if req.GetIncludePasswordChange() {
		st := connectorv1.PasswordChangeState_PASSWORD_CHANGE_STATE_NO_DENY_ACE
		if s, ok := f.pwStates[id]; ok {
			st = s
		}
		v := &connectorv1.PasswordChangeVerdict{State: st, ObjectGuid: req.GetGuid()}
		switch f.pwFaults[id] {
		case pwErr:
			return nil, status.Error(codes.Unavailable, "dc down: "+leakSentinel)
		case pwMismatch:
			v.ObjectGuid = gid(0xbad)
		case pwNoVerdict:
			v = nil
		case pwCoded:
			v = &connectorv1.PasswordChangeVerdict{State: connectorv1.PasswordChangeState_PASSWORD_CHANGE_STATE_NOT_CONFIRMED,
				ErrorCode: connectorv1.ErrorCode_ERROR_CODE_INSUFFICIENT_RIGHTS}
		case pwNoGUID:
			v.ObjectGuid = nil
		}
		hdr.PasswordChange = v
	}
	return &readStream{msgs: []*connectorv1.ReadResponse{
		{Event: &connectorv1.ReadResponse_Header{Header: hdr}},
		{Event: &connectorv1.ReadResponse_Completed{Completed: &connectorv1.ReadCompleted{}}},
	}}, nil
}

type readStream struct {
	grpc.ClientStream
	msgs []*connectorv1.ReadResponse
}

func (s *readStream) Recv() (*connectorv1.ReadResponse, error) {
	if len(s.msgs) == 0 {
		return nil, io.EOF
	}
	m := s.msgs[0]
	s.msgs = s.msgs[1:]
	return m, nil
}

func (s *readStream) CloseSend() error { return nil }
