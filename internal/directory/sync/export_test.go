package sync

import (
	"context"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/platform/store"
)

// AcknowledgeTx runs the acknowledgement in a bare transaction: a step.Step can be minted only by the operation
// runner, and the Action test in internal/modules/connections covers the Step path.
func AcknowledgeTx(s MassDeleteStore, ctx context.Context, tx store.Tx, conn inventory.ConnectionID, reviewed MassDeleteRefusal, note, by string, at time.Time) (MassDeleteRefusal, error) {
	return s.acknowledge(ctx, tx, conn, reviewed, note, by, at)
}

// BagAttrNames are the directory attributes of the bag definition.
func BagAttrNames() []string {
	var out []string
	for _, a := range bagAttrs {
		out = append(out, a.attr)
	}
	return out
}
