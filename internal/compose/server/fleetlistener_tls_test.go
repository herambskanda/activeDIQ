package server

import (
	"context"
	"net"
	"testing"

	"github.com/skenzeriq/activediq/internal/compose/config"
	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/fleet/fleetsql"
	"github.com/skenzeriq/activediq/internal/platform/store"
)

// M2a-F3 A9: a fleet address with nothing to issue its certificate from fails closed. The fleet listener
// has no certificate directory: its certificate is signed by the fleet server CA, whose key the KEK
// provider seals. Without that provider it must stop startup and never open the port.
func TestFleetListenerNeedsTLS(t *testing.T) {
	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := free.Addr().String()
	if err := free.Close(); err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{FleetAddr: addr, FleetEndpoints: []config.FleetEndpoint{{Host: "fleet.example.test", Port: 8443}}}
	l, err := startFleet(context.Background(), cfg, fleetListenerDeps{DB: &store.DB{}, Chainer: &audit.Chainer{},
		Enroller: &fleetsql.Enroller{}, Alerts: &queueAlerter{}}) // every dependency but KEK
	if l != nil || err == nil {
		t.Fatalf("started without a certificate source: %v %v", l, err)
	}
	again, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("the port is held: %v", err)
	}
	_ = again.Close()
}
