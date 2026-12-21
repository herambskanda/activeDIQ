package workflow

import (
	"slices"
	"strings"

	"github.com/skenzeriq/activediq/internal/modules/workflow/api"
	"github.com/skenzeriq/activediq/internal/platform/operation"
)

// The write kinds of a step (internal/directory/writechange keys) that have an effect of their own.
// Every other kind changes an object that stays where and as it is: modify.
var kindEffects = map[string]api.RequestItemEffect{
	"ad.object.create":         "create",
	"ad.object.delete":         "delete",
	"ad.account.enable":        "enable",
	"ad.account.disable":       "disable",
	"ad.user.resetPassword":    "reset",
	"ad.computer.resetAccount": "reset",
}

// effectOrder ranks effects: an item of several steps shows the first of these it has. It is also the
// order of the plan counts.
var effectOrder = []api.RequestItemEffect{"create", "delete", "disable", "enable", "reset", "move", "modify", "noop"}

func effectOf(r operation.PlanRow) api.RequestItemEffect {
	best := len(effectOrder) - 1 // noop: the item has no step
	for _, s := range r.Steps {
		e, ok := kindEffects[s.Kind]
		if !ok {
			e = "modify"
		}
		if i := slices.Index(effectOrder, e); i >= 0 && i < best {
			best = i
		}
	}
	return effectOrder[best]
}

func irreversible(r operation.PlanRow) bool {
	return slices.ContainsFunc(r.Steps, func(s operation.StepPlan) bool { return s.Reversibility == operation.Irreversible })
}

// planned is the first value the plan sets for one of the attributes; a secret change is never read.
func planned(r operation.PlanRow, attrs ...string) string {
	for _, a := range attrs {
		for _, s := range r.Steps {
			for _, c := range s.Diff {
				if !c.Secret && strings.EqualFold(c.Attribute, a) && len(c.After) > 0 && c.After[0] != "" {
					return c.After[0]
				}
			}
		}
	}
	return ""
}

// targetName is the label of a row, from the recorded plan alone: a name the plan sets, the planned RDN of
// a create, else the objectGUID. No directory or inventory read is made.
func targetName(r operation.PlanRow) string {
	name := planned(r, "displayName", "cn", "name", "sAMAccountName")
	if name == "" {
		if _, v, ok := strings.Cut(r.Target.RDN, "="); ok {
			name = v
		}
	}
	if name == "" {
		name = r.Target.GUID
	}
	return clip(name, 512)
}

// clip cuts s to at most n characters.
func clip(s string, n int) string {
	i := 0
	for at := range s {
		if i == n {
			return s[:at]
		}
		i++
	}
	return s
}
