package sync

import (
	"context"
	"log/slog"

	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/directory/inventory"
)

// EventAncestryOverBudget is the health event raised when a cycle moved containers whose descendants the store
// left fail-closed (TM-D32, inventory.Populated.AncestryOverBudget): the cycle committed, the rows below are out
// of every delegated scope and Unknown until a full pass repairs them.
const EventAncestryOverBudget = "sync: ancestry over budget"

// healthAncestryOverBudget raises EventAncestryOverBudget at warn level, naming the connection, the naming
// context and the count of moved containers. It raises nothing for a count of 0. Identifiers and a count only:
// no DN, no name.
func (e *Engine) healthAncestryOverBudget(id connection.ID, nc inventory.GUID, moved int) {
	if moved <= 0 {
		return
	}
	e.log().Log(context.Background(), slog.LevelWarn, EventAncestryOverBudget,
		"event", "ancestry_over_budget", "connection", string(id), "nc", string(nc), "containers", moved)
}
