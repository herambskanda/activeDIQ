package client

import (
	"context"
	"errors"

	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// RootProbe answers connection.RootProbe with one live connector read: the object by GUID with the
// connector's own Tier-0 verdict. It reads only.
type RootProbe struct{ reads Reads }

var _ connection.RootProbe = (*RootProbe)(nil)

// NewRootProbe binds the connector reads.
func NewRootProbe(r Reads) (*RootProbe, error) {
	if r == nil {
		return nil, errors.New("client: root probe needs connector reads")
	}
	return &RootProbe{reads: r}, nil
}

// ProbeRoot implements connection.RootProbe. No pins: the connector picks the DC. Every failure is an
// error, which the caller treats as "refuse".
func (p *RootProbe) ProbeRoot(ctx context.Context, tid tenant.ID, conn connection.Connection, guid string) (connection.RootState, error) {
	obj, err := p.reads.Object(authority.WithTenant(ctx, tid.String()), nil,
		authority.TargetRef{Connection: string(conn.ID), GUID: guid}, guid, true)
	if err != nil {
		return connection.RootState{}, err
	}
	// Exact match on the schema lDAPDisplayName the directory returns: any other spelling is refused.
	container := obj.Class == "organizationalUnit" || obj.Class == "container"
	return connection.RootState{Exists: obj.Exists, Tier0: obj.Tier0, Container: container}, nil
}
