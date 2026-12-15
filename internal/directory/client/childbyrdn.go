package client

import (
	"context"
	"errors"
	"io"

	"github.com/skenzeriq/activediq/internal/platform/authority"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// The search half of a create's read-back (ADR-0005 amendment M2b-F4K P7): the child of a container by its
// naming attribute, a one-level search rooted at the parent's GUID on the pinned DC. No DN is built and no
// filter text is formed here: the value travels typed and the connector escapes it through its filter AST.

// SearchStream is the receiving side of the ScopedSearch RPC.
type SearchStream interface {
	Recv() (*connectorv1.ScopedSearchResponse, error)
}

// SearchTransport opens the ScopedSearch stream of the connector serving req.Connection.
type SearchTransport interface {
	ScopedSearch(ctx context.Context, req *connectorv1.ScopedSearchRequest) (SearchStream, error)
}

var _ SearchTransport = GRPCReadTransport{}

// ScopedSearch implements SearchTransport.
func (t GRPCReadTransport) ScopedSearch(ctx context.Context, req *connectorv1.ScopedSearchRequest) (SearchStream, error) {
	cc, err := t.src.Connector(ctx, req.GetConnection().GetConnectionId())
	if err != nil {
		return nil, err
	}
	return cc.ScopedSearch(ctx, req)
}

// ambiguousAt is the number of matches that settles the answer: more than one is ambiguous.
const ambiguousAt = 2

// ChildGUIDs returns the objectGUIDs of the direct children of parent whose naming attribute ("cn", or "ou"
// for an OU) equals rdn, at most two (two already means ambiguous). It always reads on the DC pinned for
// parent.NC, whatever ctx says: with no pin it refuses (ErrReadPin), and an answer from another DC, or a
// stream without its completion marker, is an error and never "no child". A child the connector's identity
// cannot read is absent from the answer.
func (r *ConnectorReads) ChildGUIDs(ctx context.Context, pins authority.Pins, parent authority.TargetRef, namingAttr, rdn string) ([]string, error) {
	tr, ok := r.tr.(SearchTransport)
	if !ok {
		return nil, ErrNoReadTransport
	}
	if (namingAttr != "cn" && namingAttr != "ou") || rdn == "" {
		return nil, ErrInvalidOp
	}
	if len(pins) == 0 || parent.NC == "" {
		return nil, ErrReadPin
	}
	read, id, dsa, err := r.request(ctx, pins, parent, parent.GUID)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel() // abandons the LDAP search on every early return
	st, err := tr.ScopedSearch(ctx, &connectorv1.ScopedSearchRequest{
		Connection: read.Connection,
		Roots:      []*connectorv1.SearchRoot{{Guid: &connectorv1.Guid{Value: id}, NcGuid: read.NcGuid}},
		Depth:      connectorv1.SearchDepth_SEARCH_DEPTH_ONE_LEVEL,
		Filter: &connectorv1.Filter{Node: &connectorv1.Filter_Equal{Equal: &connectorv1.Comparison{
			Attribute: namingAttr, Value: &connectorv1.FilterValue{Value: &connectorv1.FilterValue_Text{Text: rdn}}}}},
		Attributes: []string{"objectClass"},
		Dc:         read.Dc,
	})
	if err != nil {
		_, err = notFoundOr(err)
		return nil, searchFailed(err)
	}
	fromPin := func(o *connectorv1.Observation) bool { return string(o.GetDc().GetDsaGuid().GetValue()) == string(dsa) }
	var found []string
	completed := false
	for {
		m, err := st.Recv()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			_, err = notFoundOr(err)
			return nil, searchFailed(err)
		}
		if completed {
			return nil, ErrReadProtocol
		}
		switch ev := m.GetEvent().(type) {
		case *connectorv1.ScopedSearchResponse_Batch:
			if !fromPin(ev.Batch.GetObserved()) {
				return nil, ErrReadPin
			}
			for _, e := range ev.Batch.GetEntries() {
				g := e.GetObjectGuid().GetValue()
				if len(g) != 16 || allZero(g) {
					return nil, ErrReadProtocol
				}
				if len(found) < ambiguousAt {
					found = append(found, formatUUID(g))
				}
			}
		case *connectorv1.ScopedSearchResponse_RootCompleted:
		case *connectorv1.ScopedSearchResponse_Completed:
			if !fromPin(ev.Completed.GetObserved()) {
				return nil, ErrReadPin
			}
			completed = true
		default:
			return nil, ErrReadProtocol
		}
	}
	if !completed {
		return nil, ErrReadProtocol
	}
	return found, nil
}

// searchFailed makes a failed search an error even where the same status on a Read is an answer
// (OBJECT_NOT_FOUND): a parent that cannot be searched says nothing about the child.
func searchFailed(err error) error {
	if err == nil {
		return ErrReadNotFound
	}
	return err
}
