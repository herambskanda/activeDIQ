// Package alerts is the failed-change alert of an approval Request (M2d-F1 S6, ADM-123; spec e2-8
// FR-33 to FR-43): which closed Requests raise one, to whom, what it holds, and who reads it.
//
// The only entry for raising is Closer: the Request completion consumer (workflow.request_close) calls it
// inside the transaction that closes or cancels the Request, so there is never a close without its alerts
// or an alert without its close. Nothing here reads a kernel table or writes to a directory.
package alerts

import (
	"slices"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/operation"
)

// Class is why an alert was raised (FR-33).
type Class string

// The four classes.
const (
	ItemFailed   Class = "item_failed"
	RunFailed    Class = "run_failed"
	NotExecuted  Class = "not_executed"
	RunCancelled Class = "run_cancelled"
)

// The most recipients of one alert (FR-34).
const maxRecipients = 50

// Counts are the Operation's items by state. It has integers only.
type Counts struct{ Failed, Succeeded, Skipped, Blocked, Cancelled, Total int }

// CountsOf sums the item counts Runner.StatusOf returns.
func CountsOf(items map[operation.ItemState]int) Counts {
	c := Counts{Failed: items[operation.ItemFailed], Succeeded: items[operation.ItemSucceeded],
		Skipped: items[operation.ItemSkipped], Blocked: items[operation.ItemBlocked], Cancelled: items[operation.ItemCancelled]}
	for _, n := range items {
		c.Total += n
	}
	return c
}

// Closed is what the completion consumer knows when it ends a Request.
type Closed struct {
	RequestID string // the Request being closed or cancelled
	// Operation is the terminal state of the linked Operation.
	Operation operation.OperationState
	// Approved says a final-stage decision set was recorded. Without it nothing is raised.
	Approved bool
	Items    Counts
}

// Classify returns the class of a closed Request, or false when it raises no alert (FR-33). A run that is
// partially succeeded only because items were blocked at plan time has no failed item and raises nothing.
func Classify(c Closed) (Class, bool) {
	if !c.Approved {
		return "", false
	}
	switch c.Operation {
	case operation.OpPartiallySucceeded:
		return ItemFailed, c.Items.Failed > 0
	case operation.OpFailed:
		return RunFailed, true
	case operation.OpPlanFailed:
		return NotExecuted, true
	case operation.OpCancelled:
		return RunCancelled, c.Items.Failed > 0
	}
	return "", false
}

// Parties are the accounts an alert may reach.
type Parties struct {
	Requester string   // empty when the requester is not an account
	Deciders  []string // accounts that recorded an approval, review pass or run
	Admins    []string // workflow.admin holders
	Owners    []string // tenant-owners, used only when nobody else is resolvable
}

// Recipients is who is told (FR-34). The requester and deciders come first, then admins in account-id
// order, at most 50; dropped counts the rest. unowned says neither requester nor decider nor (when
// notifyAdmins) admin resolved, so the alert goes to every admin and tenant-owner instead.
func Recipients(p Parties, notifyAdmins bool) (to []string, dropped int, unowned bool) {
	seen := map[string]bool{}
	add := func(ids ...string) {
		for _, id := range ids {
			if id != "" && !seen[id] {
				seen[id] = true
				to = append(to, id)
			}
		}
	}
	add(p.Requester)
	add(p.Deciders...)
	if notifyAdmins {
		add(slices.Sorted(slices.Values(p.Admins))...)
	}
	if len(to) == 0 {
		unowned = true
		add(slices.Sorted(slices.Values(p.Admins))...)
		add(slices.Sorted(slices.Values(p.Owners))...)
	}
	if len(to) > maxRecipients {
		to, dropped = to[:maxRecipients], len(to)-maxRecipients
	}
	return to, dropped, unowned
}

// Alert is one recipient's alert. Every field is an enum, integer, id or time (FW-4, FR-37): there is
// nowhere to put a name, a DN, a value, an error text or a comment.
type Alert struct {
	RequestID      string
	Class          Class
	Counts         Counts
	RaisedAt       time.Time
	AcknowledgedAt *time.Time
}

// Disclosed is what a viewer is shown: the counts only when the viewer's directory read scope is
// tenant-wide. Request items are not yet filtered by target scope (ruling c8), and a count of items the
// viewer may not read is detail they must not get, so any narrower scope sees the class alone.
func (a Alert) Disclosed(tenantWideRead bool) (Alert, bool) {
	if !tenantWideRead {
		a.Counts = Counts{}
		return a, true
	}
	return a, false
}
