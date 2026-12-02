package read

import (
	"context"

	"google.golang.org/grpc"

	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// Server is the remote transport of the read group: a connectorv1.ConnectorServer whose Read, ScopedSearch, ReadPerDC, Describe and ChangeFeed are the
// Handler's. The other RPCs stay Unimplemented; a connector binary combines the groups by routing
// each RPC to its handler (embedding two such servers would be ambiguous).
type Server struct {
	connectorv1.UnimplementedConnectorServer
	h *Handler
}

// NewServer wraps a Handler.
func NewServer(h *Handler) *Server { return &Server{h: h} }

// Read implements connectorv1.ConnectorServer.
func (s *Server) Read(req *connectorv1.ReadRequest, st grpc.ServerStreamingServer[connectorv1.ReadResponse]) error {
	return s.h.Read(st.Context(), req, st)
}

// ScopedSearch implements connectorv1.ConnectorServer.
func (s *Server) ScopedSearch(req *connectorv1.ScopedSearchRequest, st grpc.ServerStreamingServer[connectorv1.ScopedSearchResponse]) error {
	return s.h.ScopedSearch(st.Context(), req, st)
}

// ReadPerDC implements connectorv1.ConnectorServer.
func (s *Server) ReadPerDC(req *connectorv1.ReadPerDCRequest, st grpc.ServerStreamingServer[connectorv1.ReadPerDCResponse]) error {
	return s.h.ReadPerDC(st.Context(), req, st)
}

// ChangeFeed implements connectorv1.ConnectorServer.
func (s *Server) ChangeFeed(req *connectorv1.ChangeFeedRequest, st grpc.ServerStreamingServer[connectorv1.ChangeFeedResponse]) error {
	return s.h.ChangeFeed(st.Context(), req, st)
}

// Describe implements connectorv1.ConnectorServer: the topology half (naming contexts, limits).
func (s *Server) Describe(ctx context.Context, req *connectorv1.DescribeRequest) (*connectorv1.DescribeResponse, error) {
	return s.h.Describe(ctx, req)
}

// DescribeSchema implements connectorv1.ConnectorServer.
func (s *Server) DescribeSchema(req *connectorv1.DescribeSchemaRequest, st grpc.ServerStreamingServer[connectorv1.DescribeSchemaResponse]) error {
	return s.h.DescribeSchema(st.Context(), req, st)
}

// Register mounts the read group on a gRPC server.
func Register(s grpc.ServiceRegistrar, h *Handler) {
	connectorv1.RegisterConnectorServer(s, NewServer(h))
}
