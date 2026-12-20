package module

import (
	"fmt"

	"github.com/skenzeriq/activediq/internal/platform/operation"
)

// GateModule is the only module that may register the approval gate (ADR-0005, Amendment 2026-12-09
// (M2d-F1), K7: at most one gate, `workflow` the only registrant).
const GateModule ID = "workflow"

// ApprovalGate registers the approval gate (EP-4). At most one gate exists and only module
// GateModule may register it; a second call from the same module, a call from any other module
// and a nil or unnamed gate are refused. Boot hands the gate to compose/server through
// Contributions.ApprovalGate; without one the kernel keeps operation.PermissionOnly.
func (r *Registrar) ApprovalGate(g operation.Gate) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.open {
		return fmt.Errorf("%w: approval gate", ErrClosed)
	}
	if g == nil || g.ID() == "" {
		return fmt.Errorf("%w: nil or unnamed approval gate", ErrInvalid)
	}
	if r.owner != GateModule {
		return fmt.Errorf("%w: module %q registered an approval gate; only module %q may",
			ErrInvalid, r.owner, GateModule)
	}
	if r.gate != nil {
		return fmt.Errorf("%w: module %q registered an approval gate twice", ErrDuplicate, r.owner)
	}
	r.gate = g
	return nil
}

// ApprovalGate returns the registered approval gate, or nil when no module registered one.
func (c *Contributions) ApprovalGate() operation.Gate { return c.gate }
