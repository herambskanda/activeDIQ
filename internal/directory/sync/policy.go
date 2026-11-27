package sync

import (
	"strconv"
	"strings"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/attr/filetime"
	"github.com/skenzeriq/activediq/internal/directory/inventory"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// domainPolicyOf reads the policy inputs off the naming-context head's entry. An attribute that is absent,
// of another wire type or refused by the interval codec is "not read" (nil): the report then shows Unknown
// rather than a guess. PSOsReadAt is left to psoReadAt.
func domainPolicyOf(en *connectorv1.DirectoryEntry) inventory.DomainPolicy {
	var p inventory.DomainPolicy
	for _, a := range en.GetAttributes() {
		vs := a.GetValues()
		if len(vs) != 1 {
			continue
		}
		switch strings.ToLower(a.GetName()) {
		case "lockoutduration":
			p.LockoutDuration = intervalOf(vs[0], filetime.LockoutDuration)
		case "maxpwdage":
			p.MaxPwdAge = intervalOf(vs[0], filetime.MaxPwdAge)
		case "msds-logontimesyncinterval":
			if n, ok := vs[0].GetValue().(*connectorv1.AttributeValue_Int32Value); ok {
				d := int(n.Int32Value)
				p.LogonSyncIntervalDays = &d
			}
		case "msds-behavior-version":
			if n, ok := vs[0].GetValue().(*connectorv1.AttributeValue_Int32Value); ok {
				d := int(n.Int32Value)
				p.FunctionalLevel = &d
			}
		}
	}
	return p
}

func intervalOf(v *connectorv1.AttributeValue, f filetime.IntervalField) *filetime.Interval {
	n, ok := v.GetValue().(*connectorv1.AttributeValue_Int64Value)
	if !ok {
		return nil
	}
	i, err := filetime.DecodeInterval(f, strconv.FormatInt(n.Int64Value, 10))
	if err != nil {
		return nil
	}
	return &i
}

type psoKind int

const (
	notPSO psoKind = iota
	psoContainerEntry
	psoEntry
)

// psoKindOf says whether the entry is the Password Settings Container or a PSO.
func psoKindOf(en *connectorv1.DirectoryEntry) psoKind {
	for _, a := range en.GetAttributes() {
		if !strings.EqualFold(a.GetName(), "objectClass") {
			continue
		}
		for _, v := range a.GetValues() {
			switch {
			case strings.EqualFold(v.GetText(), "msDS-PasswordSettings"):
				return psoEntry
			case strings.EqualFold(v.GetText(), "msDS-PasswordSettingsContainer"):
				return psoContainerEntry
			}
		}
	}
	return notPSO
}

// psoReadAt is when the domain's PSO set counts as read in full. Only a visible Password Settings
// Container with no PSO in it proves "no PSO": the container is unreadable to a bind that lacks the right
// (AD's default ACL), and then an empty result proves nothing. When PSOs exist, their msDS-PSOAppliesTo
// edges are not read yet (T-1957), so the set is not complete either: zero time, and every account's
// lockout state stays Unknown rather than guessed.
func psoReadAt(containerSeen bool, psos int, observed time.Time) time.Time {
	if containerSeen && psos == 0 {
		return observed
	}
	return time.Time{}
}
