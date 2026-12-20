package client

import (
	"testing"

	"github.com/skenzeriq/activediq/internal/directory/inventory"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// Every basis of the contract reads back as the code the inventory and the alert row know.
func TestBasisNameRoundTripsEveryWireBasis(t *testing.T) {
	for v, name := range connectorv1.Tier0Basis_name {
		if b := connectorv1.Tier0Basis(v); v != 0 {
			if got := basisName(b); basisWire[inventory.Basis(got)] != b {
				t.Errorf("basisName(%s) = %q", name, got)
			}
		}
	}
}
