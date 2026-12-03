// Package conformancehost is the server half of the P3 remote conformance target: the Fleet service a
// gateway mounts (Enroll and the Tunnel multiplexer, bound to the connector contract). It exists so the
// conformance test in compose/connector can stand up a real mTLS gateway without importing the server
// role package, which a role package never does. It is test support: nothing in a shipped binary
// imports it.
package conformancehost

import (
	"context"

	"github.com/skenzeriq/activediq/internal/compose/server"
	"github.com/skenzeriq/activediq/internal/platform/fleet"
	"github.com/skenzeriq/activediq/internal/platform/fleet/fleetsql"
	"github.com/skenzeriq/activediq/internal/platform/fleet/gateway"
	fleetv1 "github.com/skenzeriq/activediq/internal/proto/activediq/fleet/v1"
)

// FleetService is the production Fleet service over hub, with the connector kind bound to the connector
// contract and a reporter that drops protocol-violation audits (the suite asserts on the call results).
func FleetService(hub *gateway.Hub) (fleetv1.FleetServer, error) {
	bindings, err := server.FleetBindings()
	if err != nil {
		return nil, err
	}
	return server.NewFleetService(&fleetsql.Enroller{}, server.TunnelDeps{Hub: hub, Bindings: bindings, Reporter: nopReporter{}})
}

type nopReporter struct{}

func (nopReporter) ProtocolError(context.Context, fleet.Identity, fleet.Violation) error { return nil }
