package operation

import (
	"context"
	"errors"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

type downAlerts struct{}

func (downAlerts) Alert(context.Context, store.Tx, tenant.ID, Alert) error {
	return errors.New("down")
}

// A platform Action and a stuck plan can both be tried again, so neither commits without its alert
// (ADR-0009 §6). A Tier-0 record and a gate error cannot wait.
func TestOnlyUnrepeatableRecordsCommitWithoutAlert(t *testing.T) {
	r := &Runner{cfg: Config{Alerts: downAlerts{}}}
	for reason, commits := range map[string]bool{
		ReasonTier0AfterWrite: true, ReasonGateError: true,
		ReasonPlatformAction: false, reasonPlanExpiryStuck: false,
	} {
		committed := false
		tx := func(ctx context.Context, fn func(context.Context, store.Tx) error) error {
			err := fn(ctx, nil)
			committed = committed || err == nil
			return err
		}
		err := r.alerted(context.Background(), tenant.New(), tx, func(ctx context.Context, q store.Tx, raise raiser) error {
			return raise(ctx, q, Alert{Reason: reason})
		})
		if committed != commits || (err == nil) != commits {
			t.Errorf("%s: committed = %v, err = %v", reason, committed, err)
		}
	}
}
