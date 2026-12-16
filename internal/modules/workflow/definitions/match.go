package definitions

import (
	"slices"

	"github.com/skenzeriq/activediq/internal/platform/operation"
)

// Subject is what one planned operation offers to AppliesTo. Scopes lists every scope that contains
// any of its targets; a caller that cannot work them out must fail, not pass an empty list.
type Subject struct {
	Action          string
	Origin          string
	HoldReason      operation.HoldReason
	Items           int
	RequesterRoles  []string
	RequesterGroups []string
	Scopes          []Scope
}

// Match returns the one definition that governs s: of those that match, the lowest order (FR-06).
func Match(published []Published, s Subject) (Published, bool) {
	var best Published
	found := false
	for _, p := range published {
		if !p.AppliesTo.matches(s) {
			continue
		}
		if !found || p.Order < best.Order || (p.Order == best.Order && p.ID < best.ID) {
			best, found = p, true
		}
	}
	return best, found
}

func (t AppliesTo) matches(s Subject) bool {
	named := slices.Contains(t.HoldReasons, s.HoldReason)
	if !named && (len(t.HoldReasons) > 0 || kernelHeld(s.HoldReason)) {
		return false
	}
	return s.Items >= t.MinItems &&
		(len(t.Actions) == 0 || slices.Contains(t.Actions, s.Action)) &&
		(len(t.Origins) == 0 || slices.Contains(t.Origins, s.Origin)) &&
		anyOf(t.Scopes, s.Scopes) &&
		anyOf(t.RequesterRoles, s.RequesterRoles) &&
		anyOf(t.RequesterGroups, s.RequesterGroups)
}

// anyOf is true when the criterion is empty or shares a member with what the subject has.
func anyOf[T comparable](want, have []T) bool {
	return len(want) == 0 || slices.ContainsFunc(have, func(h T) bool { return slices.Contains(want, h) })
}
