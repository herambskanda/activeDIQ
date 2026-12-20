package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// Errors of the connector read adapter. None carries an object identifier or a connector message.
var (
	ErrNoReadTransport = errors.New("client: no read transport wired")
	ErrNoTier0Verdict  = errors.New("client: read returned no tier0 verdict")
	ErrReadTenant      = errors.New("client: read has no tenant in its context")
	ErrReadConnection  = errors.New("client: connection not readable for this tenant")
	ErrReadPin         = errors.New("client: pinned read without a usable DSA pin")
	ErrReadProtocol    = errors.New("client: read stream violates the contract")
	ErrReadIdentity    = errors.New("client: read returned a different object than asked")
	ErrReadDirectory   = errors.New("client: connection has no verified directory identity")
	ErrReadNotFound    = errors.New("client: object to count children of does not exist")
)

// childCountCap is the most children the connector counts (§5.3a); a larger count is a violation.
const childCountCap = 1000

// ChildCount is the connector's one-level child count of a container: exact up to the cap, then
// Count is the cap and Capped is true. It is released to the delete preview only (§5.3a).
type ChildCount struct {
	Count  uint32
	Capped bool
}

// ReadStream is the receiving side of the Read RPC. The generated grpc.ServerStreamingClient
// satisfies it.
type ReadStream interface {
	Recv() (*connectorv1.ReadResponse, error)
}

// ReadTransport opens the Read stream of the connector serving req.Connection. The gRPC transport
// implements it; the generated client is referenced there and nowhere else.
type ReadTransport interface {
	Read(ctx context.Context, req *connectorv1.ReadRequest) (ReadStream, error)
}

// ConnectorReads is the Reads implementation over the connector's Read RPC.
type ConnectorReads struct {
	conns ConnectionSource
	tr    ReadTransport
}

var _ Reads = (*ConnectorReads)(nil)

// NewConnectorReads returns the adapter. Every argument is required; a missing one is an error here
// rather than a silent unpinned read later. The Tier-0 verdict is not a port: it rides on the Read
// header (ReadHeader.tier0), computed by the connector on the DC that served the read.
func NewConnectorReads(conns ConnectionSource, tr ReadTransport) (*ConnectorReads, error) {
	switch {
	case conns == nil:
		return nil, errors.New("client: connector reads need a connection source")
	case tr == nil:
		return nil, ErrNoReadTransport
	}
	return &ConnectorReads{conns: conns, tr: tr}, nil
}

// Object implements Reads. The connection is resolved under the tenant of ctx (authority.WithTenant),
// so a connection ID of another tenant is not found and the read fails. With pins, the read goes to
// the DC pinned for the target's naming context, by DSA GUID (authority.DSAPinsFrom), and a pin
// without a DSA GUID is an error, never an unpinned read (rule 5). With no pins at all (a read of a
// container for scope-root ancestry) the DcSelection is left unset and the connector picks one DC for
// the call, unless ctx is a Plan context (authority.PinRequiredFrom), which is refused with ErrReadPin.
// Every failure returns an error, which the caller treats as "refuse".
func (r *ConnectorReads) Object(ctx context.Context, pins authority.Pins, target authority.TargetRef, guid string, needTier0 bool) (ObjectRead, error) {
	req, id, dsa, err := r.request(ctx, pins, target, guid)
	if err != nil {
		return ObjectRead{}, err
	}
	req.IncludeTier0 = needTier0
	return r.read(ctx, req, id, needTier0, false, dsa)
}

// Attributes reads one object live and returns the named single-valued attributes as text in
// ObjectRead.Attrs (an Integer or Large Integer renders as decimal; a multi-valued or other-syntax
// attribute is left out). It exists for the help desk's destination read (ENH-09 4.12, 4.13) and takes no
// pins: the connector picks the DC for the call. The Tier-0 verdict is asked for with the attributes, so
// a protected account is known from the same read.
func (r *ConnectorReads) Attributes(ctx context.Context, target authority.TargetRef, guid string, attrs []string) (ObjectRead, error) {
	req, id, _, err := r.request(ctx, nil, target, guid)
	if err != nil {
		return ObjectRead{}, err
	}
	req.Attributes = append([]string{"objectClass"}, attrs...)
	req.IncludeTier0 = true
	return r.read(ctx, req, id, true, false, nil)
}

// attrText renders the one value of a single-valued attribute, or false.
func attrText(a *connectorv1.Attribute) (string, bool) {
	if len(a.GetValues()) != 1 {
		return "", false
	}
	switch v := a.GetValues()[0].GetValue().(type) {
	case *connectorv1.AttributeValue_Text:
		return v.Text, true
	case *connectorv1.AttributeValue_Int32Value:
		return strconv.FormatInt(int64(v.Int32Value), 10), true
	case *connectorv1.AttributeValue_Int64Value:
		return strconv.FormatInt(v.Int64Value, 10), true
	}
	return "", false
}

// ChildCount reads the number of immediate children of the container target (connector-contract
// §5.3a), capped by the connector at 1,000. It exists for the delete Action's blocked-with-count
// preview of an OU and nothing else (no screen shows it as a statistic, LF-39); it is a separate
// method so that no facts read can ask for it. The count is what the connector's identity sees: it
// never proves a leaf, the DC decides at delete time. A class other than organizationalUnit or
// container is an error.
func (r *ConnectorReads) ChildCount(ctx context.Context, pins authority.Pins, target authority.TargetRef, guid string) (ChildCount, error) {
	req, id, dsa, err := r.request(ctx, pins, target, guid)
	if err != nil {
		return ChildCount{}, err
	}
	req.IncludeChildCount = true
	o, err := r.read(ctx, req, id, false, true, dsa)
	if err != nil {
		return ChildCount{}, err
	}
	if !o.Exists {
		return ChildCount{}, ErrReadNotFound
	}
	return o.Children, nil
}

// request builds the ReadRequest of one object, resolving the connection and the pin.
func (r *ConnectorReads) request(ctx context.Context, pins authority.Pins, target authority.TargetRef, guid string) (*connectorv1.ReadRequest, []byte, []byte, error) {
	tidText, ok := authority.TenantFrom(ctx)
	if !ok {
		return nil, nil, nil, ErrReadTenant
	}
	tid, err := tenant.Parse(tidText)
	if err != nil {
		return nil, nil, nil, ErrReadTenant
	}
	id, err := parseUUID(guid)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("%w: object GUID", ErrInvalidOp)
	}
	conn, err := r.conns.Get(ctx, tid, connection.ID(target.Connection))
	if err != nil || string(conn.ID) != target.Connection || conn.RetiredAt != nil {
		return nil, nil, nil, ErrReadConnection
	}

	// The connector refuses a read whose directory identity is not the one it serves; the identity is
	// the connection record's. An unverified connection has none and the read is refused here.
	ident := directoryOf(conn)
	if ident == nil {
		return nil, nil, nil, ErrReadDirectory
	}
	req := &connectorv1.ReadRequest{
		Connection: &connectorv1.ConnectionRef{ConnectionId: target.Connection, DirectoryIdentity: ident},
		Guid:       &connectorv1.Guid{Value: id},
		Attributes: []string{"objectClass"},
	}
	var dsa []byte
	if nc := string(target.NC); nc != "" {
		ncb, err := parseUUID(nc)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("%w: naming context", ErrInvalidOp)
		}
		req.NcGuid = &connectorv1.Guid{Value: ncb}
	}
	if len(pins) > 0 {
		if target.NC == "" || pins[target.NC] == "" {
			return nil, nil, nil, ErrReadPin
		}
		dsa, err = parseUUID(authority.DSAPinsFrom(ctx)[target.NC])
		if err != nil || allZero(dsa) {
			return nil, nil, nil, ErrReadPin
		}
		req.Dc = &connectorv1.DcSelection{PinnedDsaGuid: &connectorv1.Guid{Value: dsa}}
		req.PinRequired = authority.PinRequiredFrom(ctx)
	} else if authority.PinRequiredFrom(ctx) {
		// A Plan context (authority.WithPinRequired) never reads on a DC the connector picks (ADR-0005
		// amendment M2b-F4K P4a): the no-pins branch is for the scope-ancestry read, made on no Plan ctx.
		return nil, nil, nil, ErrReadPin
	}

	return req, id, dsa, nil
}

// read folds the Read stream: exactly one header, then chunks, then one completed; anything else is
// a protocol error. OBJECT_NOT_FOUND is an answer (Exists false); every other error is an error.
func (r *ConnectorReads) read(ctx context.Context, req *connectorv1.ReadRequest, want []byte, needTier0, needCount bool, pin []byte) (ObjectRead, error) {
	st, err := r.tr.Read(ctx, req)
	if err != nil {
		return notFoundOr(err)
	}
	var (
		out       ObjectRead
		header    bool
		completed bool
	)
	for {
		m, err := st.Recv()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return notFoundOr(err)
		}
		if completed {
			return ObjectRead{}, ErrReadProtocol
		}
		switch ev := m.GetEvent().(type) {
		case *connectorv1.ReadResponse_Header:
			if header || ev.Header.GetEntry() == nil {
				return ObjectRead{}, ErrReadProtocol
			}
			e := ev.Header.GetEntry()
			if string(e.GetObjectGuid().GetValue()) != string(want) {
				return ObjectRead{}, ErrReadIdentity
			}
			// A pinned read is served by the pinned DC or fails: a header that names another DC
			// (or none) is refused, never accepted as an answer from the wrong replica.
			if len(pin) != 0 {
				dsa := ev.Header.GetObserved().GetDc().GetDsaGuid().GetValue()
				if string(dsa) != string(pin) {
					return ObjectRead{}, ErrReadPin
				}
			}
			// The verdict is present exactly when asked for; a missing one is an error, never false.
			if needTier0 {
				if ev.Header.GetTier0() == nil {
					return ObjectRead{}, ErrNoTier0Verdict
				}
				out.Tier0 = ev.Header.GetTier0().GetTier0()
			} else if ev.Header.GetTier0() != nil {
				return ObjectRead{}, ErrReadProtocol
			}
			// Likewise the count: present exactly when asked for, and never zero-by-absence.
			if needCount {
				c := ev.Header.GetChildCount()
				if c == nil {
					return ObjectRead{}, ErrReadProtocol
				}
				if c.GetCount() > childCountCap || (c.GetCapped() && c.GetCount() != childCountCap) {
					return ObjectRead{}, ErrReadProtocol
				}
				out.Children = ChildCount{Count: c.GetCount(), Capped: c.GetCapped()}
			} else if ev.Header.GetChildCount() != nil {
				return ObjectRead{}, ErrReadProtocol
			}
			header = true
			out.Exists = true
			for _, a := range e.GetAttributes() {
				if v := a.GetValues(); strings.EqualFold(a.GetName(), "objectClass") && a.GetComplete() && len(v) > 0 {
					last := v[len(v)-1] // text by schema; octets where the syntax is unknown
					out.Class = last.GetText() + string(last.GetOctets())
				}
				if t, ok := attrText(a); ok {
					if out.Attrs == nil {
						out.Attrs = map[string]string{}
					}
					out.Attrs[strings.ToLower(a.GetName())] = t
				}
			}
			if p := e.GetParentGuid().GetValue(); len(p) != 0 {
				if len(p) != 16 || allZero(p) {
					return ObjectRead{}, ErrReadProtocol
				}
				out.Parent = formatUUID(p)
			}
		case *connectorv1.ReadResponse_Chunk:
			if !header {
				return ObjectRead{}, ErrReadProtocol
			}
		case *connectorv1.ReadResponse_Completed:
			if !header {
				return ObjectRead{}, ErrReadProtocol
			}
			completed = true
		default:
			return ObjectRead{}, ErrReadProtocol
		}
	}
	if !header || !completed {
		return ObjectRead{}, ErrReadProtocol // a stream that ends early is an incomplete read
	}
	return out, nil
}

func notFoundOr(err error) (ObjectRead, error) {
	var re *RemoteError
	if errors.As(FromStatus(err), &re) && re.Err.GetCode() == connectorv1.ErrorCode_ERROR_CODE_OBJECT_NOT_FOUND {
		return ObjectRead{Exists: false}, nil
	}
	// Over the fleet tunnel a CallClose carries only a status code and fixed text (TM-D24 C), so the
	// typed ConnectorError detail does not arrive. The connector maps exactly one of its codes,
	// OBJECT_NOT_FOUND, to gRPC NotFound, and the tunnel's own refusals are never NotFound, so a
	// bare NotFound on a Read is that answer. Every other status stays an error.
	if st, ok := status.FromError(err); ok && st.Code() == codes.NotFound {
		return ObjectRead{Exists: false}, nil
	}
	return ObjectRead{}, fmt.Errorf("client: connector read: %w", FromStatus(err))
}

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

func formatUUID(b []byte) string {
	const hexd = "0123456789abcdef"
	out := make([]byte, 0, 36)
	for i, c := range b {
		if i == 4 || i == 6 || i == 8 || i == 10 {
			out = append(out, '-')
		}
		out = append(out, hexd[c>>4], hexd[c&15])
	}
	return string(out)
}
