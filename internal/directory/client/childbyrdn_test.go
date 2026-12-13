package client

import (
	"context"
	"errors"
	"io"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/authority"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// searchTr is a fake transport that serves one ScopedSearch and records its request.
type searchTr struct {
	ReadTransport
	got    []*connectorv1.ScopedSearchRequest
	events []*connectorv1.ScopedSearchResponse
}

type searchEvents struct {
	ev []*connectorv1.ScopedSearchResponse
}

func (s *searchEvents) Recv() (*connectorv1.ScopedSearchResponse, error) {
	if len(s.ev) == 0 {
		return nil, io.EOF
	}
	m := s.ev[0]
	s.ev = s.ev[1:]
	return m, nil
}

func (s *searchTr) ScopedSearch(_ context.Context, req *connectorv1.ScopedSearchRequest) (SearchStream, error) {
	s.got = append(s.got, req)
	return &searchEvents{s.events}, nil
}

func observed(dsa string) *connectorv1.Observation {
	return &connectorv1.Observation{Dc: &connectorv1.DcIdentity{DsaGuid: guidOf(dsa)}}
}

func batchOf(dsa string, guids ...string) *connectorv1.ScopedSearchResponse {
	b := &connectorv1.SearchBatch{Observed: observed(dsa)}
	for _, g := range guids {
		b.Entries = append(b.Entries, &connectorv1.DirectoryEntry{ObjectGuid: guidOf(g)})
	}
	return &connectorv1.ScopedSearchResponse{Event: &connectorv1.ScopedSearchResponse_Batch{Batch: b}}
}

func doneAt(dsa string) *connectorv1.ScopedSearchResponse {
	return &connectorv1.ScopedSearchResponse{Event: &connectorv1.ScopedSearchResponse_Completed{Completed: &connectorv1.SearchCompleted{Observed: observed(dsa)}}}
}

var parentTgt = authority.TargetRef{Connection: "c1", GUID: tOU, NC: tNC}

func searchReads(t *testing.T, tr *searchTr) *ConnectorReads {
	t.Helper()
	r := setup(t, &fakeConnector{})
	r.tr = tr
	return r
}

const hostileRDN = "a,b+c)(cn=*"

func TestChildByRDNPinnedAndMarked(t *testing.T) {
	tr := &searchTr{events: []*connectorv1.ScopedSearchResponse{batchOf(tDSA, tUser), doneAt(tDSA)}}
	r := searchReads(t, tr)
	ctx := authority.WithPinRequired(ctxFor(tTenant, authority.DSAPins{tNC: tDSA}))
	got, err := r.ChildGUIDs(ctx, authority.Pins{tNC: "dc1"}, parentTgt, "cn", hostileRDN)
	if err != nil || len(got) != 1 || got[0] != tUser {
		t.Fatalf("got %v, %v", got, err)
	}
	q := tr.got[0]
	if string(q.GetDc().GetPinnedDsaGuid().GetValue()) != string(guidOf(tDSA).GetValue()) {
		t.Fatalf("dc selection = %v", q.GetDc())
	}
	if q.GetDepth() != connectorv1.SearchDepth_SEARCH_DEPTH_ONE_LEVEL || len(q.GetRoots()) != 1 ||
		string(q.GetRoots()[0].GetGuid().GetValue()) != string(guidOf(tOU).GetValue()) || q.GetRoots()[0].GetNcGuid() == nil {
		t.Fatalf("not a one-level search rooted at the parent GUID: %v", q)
	}
	// The RDN travels as a typed value, verbatim: the connector escapes it through the filter AST.
	if eq := q.GetFilter().GetEqual(); eq.GetAttribute() != "cn" || eq.GetValue().GetText() != hostileRDN {
		t.Fatalf("filter = %v", q.GetFilter())
	}
}

func TestChildByRDNRefusals(t *testing.T) {
	pins, ctx := authority.Pins{tNC: "dc1"}, ctxFor(tTenant, authority.DSAPins{tNC: tDSA})
	other := "99999999-9999-4999-8999-999999999999"
	cases := map[string]struct {
		events []*connectorv1.ScopedSearchResponse
		pins   authority.Pins
		attr   string
		rdn    string
		want   error
	}{
		"no pins":                 {nil, nil, "cn", "a", ErrReadPin},
		"pin of another NC":       {nil, authority.Pins{"x": "dc1"}, "cn", "a", ErrReadPin},
		"attribute not a naming":  {nil, pins, "memberOf", "a", ErrInvalidOp},
		"empty rdn":               {nil, pins, "cn", "", ErrInvalidOp},
		"no completion marker":    {[]*connectorv1.ScopedSearchResponse{batchOf(tDSA, tUser)}, pins, "cn", "a", ErrReadProtocol},
		"batch from another DC":   {[]*connectorv1.ScopedSearchResponse{batchOf(other, tUser), doneAt(tDSA)}, pins, "cn", "a", ErrReadPin},
		"completed on another DC": {[]*connectorv1.ScopedSearchResponse{doneAt(other)}, pins, "cn", "a", ErrReadPin},
		"event after completion":  {[]*connectorv1.ScopedSearchResponse{doneAt(tDSA), batchOf(tDSA, tUser)}, pins, "cn", "a", ErrReadProtocol},
		"entry without a guid": {[]*connectorv1.ScopedSearchResponse{{Event: &connectorv1.ScopedSearchResponse_Batch{Batch: &connectorv1.SearchBatch{
			Entries: []*connectorv1.DirectoryEntry{{}}, Observed: observed(tDSA)}}}, doneAt(tDSA)}, pins, "cn", "a", ErrReadProtocol},
	}
	for name, c := range cases {
		tr := &searchTr{events: c.events}
		got, err := searchReads(t, tr).ChildGUIDs(ctx, c.pins, parentTgt, c.attr, c.rdn)
		if !errors.Is(err, c.want) || got != nil {
			t.Errorf("%s: got %v, %v; want %v", name, got, err, c.want)
		}
	}
}

func TestChildByRDNAnswersZeroAndMany(t *testing.T) {
	pins, ctx := authority.Pins{tNC: "dc1"}, ctxFor(tTenant, authority.DSAPins{tNC: tDSA})
	got, err := searchReads(t, &searchTr{events: []*connectorv1.ScopedSearchResponse{doneAt(tDSA)}}).ChildGUIDs(ctx, pins, parentTgt, "ou", "a")
	if err != nil || len(got) != 0 {
		t.Fatalf("none: %v %v", got, err)
	}
	got, err = searchReads(t, &searchTr{events: []*connectorv1.ScopedSearchResponse{batchOf(tDSA, tUser, tHead, tOU), doneAt(tDSA)}}).ChildGUIDs(ctx, pins, parentTgt, "cn", "a")
	if err != nil || len(got) != 2 {
		t.Fatalf("many: %v %v, want the two that show ambiguity", got, err)
	}
}
