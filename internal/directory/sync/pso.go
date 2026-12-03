package sync

import (
	"context"
	"errors"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/platform/store"
)

// PSOFeed is what one cycle learned of one Password Settings Object: its values (when the cycle delivered
// them), the msDS-PSOAppliesTo targets added and removed, and how many values the directory holds now.
type PSOFeed struct {
	PSO, NC inventory.GUID
	// Values is nil when the cycle did not deliver the PSO's own attributes (a delta that carried only the
	// msDS-PSOAppliesTo change).
	Values *inventory.PSO
	// Add and Remove are the msDS-PSOAppliesTo targets (user or group GUIDs) added and removed.
	Add, Remove []inventory.GUID
	// DirectoryCount is the number of msDS-PSOAppliesTo values the directory holds for the PSO after this
	// cycle's changes: the full value count of the read (ranged to the terminal range), never the delta's size.
	DirectoryCount int
}

// PSOStored is what StorePSOs did.
type PSOStored struct {
	// NotStored counts PSOs whose edges arrived past the applies budget before their values were stored
	// (inventory.ErrPSONotStored). The PSO reads Unknown until a read delivers its values; the cycle commits.
	NotStored int
}

// StorePSOs writes a cycle's PSO feeds through the policy store in the caller's transaction, in the order
// inventory.PolicyWriter needs (T-1559, TM-D32):
//
//  1. SetPSO before the PSO's edges, so the row that carries the over-budget marker exists;
//  2. an edge refused with ErrPSONotStored is counted and skipped, never a failed cycle: a PSO with no row is
//     Unknown already;
//  3. SetPSOAppliesRead last, after every removal is applied, with the directory's value count: the marker
//     clears only when that count equals the stored edges, so it runs every cycle for every PSO named.
func StorePSOs(ctx context.Context, tx store.Tx, ps PolicyStore, conn inventory.ConnectionID, observed time.Time, feeds []PSOFeed) (PSOStored, error) {
	var out PSOStored
	if ps == nil {
		return out, nil
	}
	for _, f := range feeds {
		if f.Values != nil {
			if err := ps.SetPSO(ctx, tx, conn, f.PSO, f.NC, *f.Values, observed); err != nil {
				return out, err
			}
		}
		notStored := false
		for _, t := range f.Add {
			if err := ps.SetPSOApplies(ctx, tx, conn, f.PSO, t, observed); err != nil {
				if errors.Is(err, inventory.ErrPSONotStored) {
					notStored = true
					continue
				}
				return out, err
			}
		}
		for _, t := range f.Remove {
			if err := ps.RemovePSOApplies(ctx, tx, conn, f.PSO, t, observed); err != nil {
				return out, err
			}
		}
		if notStored {
			out.NotStored++
		}
		if err := ps.SetPSOAppliesRead(ctx, tx, conn, f.PSO, f.DirectoryCount); err != nil {
			return out, err
		}
	}
	return out, nil
}
