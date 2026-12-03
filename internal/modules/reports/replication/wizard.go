// Package replication is the report-side half of SYS-03 DC Replication Status (ADM-092, TM-D31): the hardening
// wizard's grant plan for the optional Monitor Active Directory Replication right (R14), and the derivation of
// the report's rows, coverage and status counts from what the connector read. It makes no directory call and
// holds no definition of its own; the one engine runs the report.
package replication

import (
	"errors"
	"fmt"

	"github.com/skenzeriq/activediq/internal/directory/attr/guid"
	"github.com/skenzeriq/activediq/internal/directory/attr/sid"
	"github.com/skenzeriq/activediq/internal/directory/sd"
)

// Wizard refusals (TM-D31 rules 2 and 3, R14).
var (
	ErrNoHeads          = errors.New("replication: no partition head to grant on")
	ErrNilRight         = errors.New("replication: the Monitor-Topology rights GUID was not read from the forest")
	ErrWiderRight       = errors.New("replication: that rights GUID is a replication data or topology-write right, not Monitor-Topology")
	ErrPrivilegedGroup  = errors.New("replication: the trustee is a privileged or broad principal; use a dedicated read-only group")
	ErrDuplicateHead    = errors.New("replication: the same partition head is listed twice")
	ErrNotMonitorRights = errors.New("replication: the plan would not be exactly the Monitor-Topology ACE")
)

// widerRights are the control access rights the wizard must never emit in place of Monitor-Topology: the data
// replication rights (Get-Changes and friends are C11, never interchangeable with R14) and the topology writers.
var widerRights = map[string]string{
	"1131f6aa-9c07-11d1-f79f-00c04fc2dcd2": "DS-Replication-Get-Changes",
	"1131f6ad-9c07-11d1-f79f-00c04fc2dcd2": "DS-Replication-Get-Changes-All",
	"89e95b76-444d-4c62-991a-0facbeda640c": "DS-Replication-Get-Changes-In-Filtered-Set",
	"1131f6ab-9c07-11d1-f79f-00c04fc2dcd2": "DS-Replication-Synchronize",
	"1131f6ac-9c07-11d1-f79f-00c04fc2dcd2": "DS-Replication-Manage-Topology",
}

// privilegedRIDs are the domain-relative RIDs of groups that already hold more than a read-only monitor needs.
var privilegedRIDs = map[uint32]bool{
	512: true, // Domain Admins
	516: true, // Domain Controllers
	518: true, // Schema Admins
	519: true, // Enterprise Admins
	520: true, // Group Policy Creator Owners
	548: true, // Account Operators (domain-local)
	549: true, // Server Operators
}

// privilegedSIDs are the well-known principals that are too broad or too powerful to hold R14.
var privilegedSIDs = map[string]bool{
	"S-1-1-0":      true, // Everyone
	"S-1-5-11":     true, // Authenticated Users
	"S-1-5-18":     true, // SYSTEM
	"S-1-5-32-544": true, // Administrators
	"S-1-5-32-548": true, // Account Operators
	"S-1-5-32-549": true, // Server Operators
}

// HeadGrant is one typed ACE for one partition head. It is the wizard's output and nothing else: activeDIQ shows
// it and the customer applies it; the product never writes it (TM-D3).
type HeadGrant struct {
	Head guid.GUID
	ACE  sd.NewACE
}

// PlanGrants is the wizard output for SYS-03: exactly one allow ACE per partition head, mask Control Access
// only, ObjectType the Monitor-Topology rights GUID the caller read from the forest's rightsGuid, trustee a SID,
// and no inheritance flags (the heads only, not their children). It refuses a wider data or topology right, a
// privileged trustee, a nil GUID, a duplicate head and an empty head list.
func PlanGrants(trustee sid.SID, monitorTopology guid.GUID, heads []guid.GUID) ([]HeadGrant, error) {
	if monitorTopology == (guid.GUID{}) {
		return nil, ErrNilRight
	}
	if name, bad := widerRights[monitorTopology.String()]; bad {
		return nil, fmt.Errorf("%w: %s", ErrWiderRight, name)
	}
	if trusteeRefused(trustee) {
		return nil, ErrPrivilegedGroup
	}
	if len(heads) == 0 {
		return nil, ErrNoHeads
	}
	seen := make(map[guid.GUID]bool, len(heads))
	out := make([]HeadGrant, 0, len(heads))
	for _, h := range heads {
		if h == (guid.GUID{}) || seen[h] {
			return nil, ErrDuplicateHead
		}
		seen[h] = true
		right := monitorTopology
		out = append(out, HeadGrant{Head: h, ACE: sd.NewACE{
			Deny:       false,
			Trustee:    trustee,
			Mask:       sd.MaskControlAccess,
			ObjectType: &right,
			Flags:      0,
		}})
	}
	return out, nil
}

func trusteeRefused(t sid.SID) bool {
	if t == (sid.SID{}) || privilegedSIDs[t.String()] {
		return true
	}
	if _, ok := t.DomainSID(); ok {
		if rid, ok := t.RID(); ok && privilegedRIDs[rid] && len(t.String()) > len("S-1-5-21-") && t.String()[:9] == "S-1-5-21-" {
			return true
		}
	}
	return false
}
