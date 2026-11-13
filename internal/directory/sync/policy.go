package sync

import (
	"strconv"
	"strings"

	"github.com/skenzeriq/activediq/internal/directory/attr/filetime"
	"github.com/skenzeriq/activediq/internal/directory/inventory"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// domainPolicyOf reads the policy inputs off the naming-context head's entry. An attribute that is absent,
// of another wire type or refused by the interval codec is "not read" (nil): the report then shows Unknown
// rather than a guess. PSOs are not read here (PSOsReadAt stays zero, so no user is said to have no PSO).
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
