package hardening

import (
	"errors"

	adguid "github.com/skenzeriq/activediq/internal/directory/attr/guid"
	"github.com/skenzeriq/activediq/internal/directory/attr/sid"
	"github.com/skenzeriq/activediq/internal/directory/sd"
)

// RestoreReadGroupName is the name of the dedicated domain-local group the Deleted Objects grant
// goes to (TM-D33 rule 1; decided in T-1735, was PROPOSED). Its only member is the connector's
// connection identity. The plan takes the group's SID, never the name: names are resolved against
// the directory by the caller.
const RestoreReadGroupName = "adq-restore-read"

// RestoreGrantMask is the whole grant: List Contents and Read Control, no Read Property (TM-D33 rule 1).
const RestoreGrantMask = sd.MaskListContents | sd.MaskReadControl

// Errors of the restore-grant plans; stable text, never a value.
var (
	ErrNoDomain        = errors.New("hardening: restore grant needs the domain head GUID")
	ErrGroupNotAllowed = errors.New("hardening: the grant trustee must be a dedicated group, not a built-in or broad principal")
	ErrAlreadyGranted  = errors.New("hardening: the container already has an ACE for this group")
	ErrNoGrantACE      = errors.New("hardening: the container has no restore-grant ACE for this group to remove")
	ErrBaseNotReadable = errors.New("hardening: the base descriptor needs an owner and a DACL list")
)

// StepKind is one action of a plan, in the order the administrator performs it.
type StepKind uint8

const (
	// StepTakeOwnership: the administrator takes ownership of CN=Deleted Objects of the domain, with
	// their own credential. No bytes: the container's default DACL does not let anyone else write it.
	StepTakeOwnership StepKind = iota + 1
	// StepWriteOwnerAndDACL: write owner and DACL (SD_FLAGS 0x5) back with Write.Value(); the owner is
	// SYSTEM again afterwards.
	StepWriteOwnerAndDACL
)

// Step is one action. Write is set only for StepWriteOwnerAndDACL.
type Step struct {
	Kind  StepKind
	Write sd.OwnerResetWrite
}

// RestoreGrantPlan is the reviewed plan for one domain's CN=Deleted Objects (TM-D33 rule 2). The
// container is addressed at apply time by its WKGUID (18E2EA80684F11D2B9AA00C04F79F805) under the
// domain head; Domain keys the plan.
type RestoreGrantPlan struct {
	Domain adguid.GUID
	Group  sid.SID
	Steps  []Step
	// Preview is what the DACL write changes: the inserted or removed ACE indexes.
	Preview sd.Plan
}

// RestoreInput is what a plan is made from.
type RestoreInput struct {
	// Domain is the domain NC head's objectGUID.
	Domain adguid.GUID
	// Group is the SID of the dedicated group (RestoreReadGroupName).
	Group sid.SID
	// Base is the container's descriptor as the administrator read it (owner and DACL).
	Base sd.SD
	// Applier is the token of the administrator who will apply the plan; nil means a member of the
	// built-in Administrators. The planner refuses a plan that leaves the applier unable to write the DACL.
	Applier *sd.Principal
}

// PlanRestoreGrant is the grant plan: take ownership, add exactly one ACE (List Contents and Read
// Control, no inheritance flags, trustee the dedicated group), write owner and DACL with the owner
// reset to SYSTEM.
func PlanRestoreGrant(in RestoreInput) (RestoreGrantPlan, error) {
	if err := in.check(); err != nil {
		return RestoreGrantPlan{}, err
	}
	for _, a := range in.Base.DACL.ACEs {
		if a.Kind != sd.Opaque && a.Trustee == in.Group {
			return RestoreGrantPlan{}, ErrAlreadyGranted
		}
	}
	return in.plan(sd.ACEDiff{Add: []sd.NewACE{{Trustee: in.Group, Mask: RestoreGrantMask}}})
}

// PlanRestoreRemoval is the removal plan, the same shape: take ownership, drop the group's grant ACE
// (matched on type, mask, flags and trustee, not on position), write owner and DACL with the owner
// reset to SYSTEM.
func PlanRestoreRemoval(in RestoreInput) (RestoreGrantPlan, error) {
	if err := in.check(); err != nil {
		return RestoreGrantPlan{}, err
	}
	var rm []sd.ACERef
	for i, a := range in.Base.DACL.ACEs {
		if a.Kind == sd.Basic && a.Type == sd.TypeAccessAllowed && a.Trustee == in.Group && a.Mask == RestoreGrantMask && a.Flags == 0 {
			rm = append(rm, sd.ACERef{Index: i, Digest: sd.DigestACE(a)})
		}
	}
	if len(rm) == 0 {
		return RestoreGrantPlan{}, ErrNoGrantACE
	}
	return in.plan(sd.ACEDiff{Remove: rm})
}

func (in RestoreInput) plan(d sd.ACEDiff) (RestoreGrantPlan, error) {
	applier := sd.PrincipalFromSIDs(builtinAdministrators)
	if in.Applier != nil {
		applier = *in.Applier
	}
	w, pv, err := sd.PlanDACLWithSystemOwner(in.Base, d, nil, sd.ObjectCtx{ObjectGUID: in.Domain, Connector: applier}, sd.PlanOpts{})
	if err != nil {
		return RestoreGrantPlan{}, err
	}
	return RestoreGrantPlan{Domain: in.Domain, Group: in.Group, Preview: pv,
		Steps: []Step{{Kind: StepTakeOwnership}, {Kind: StepWriteOwnerAndDACL, Write: w}}}, nil
}

func (in RestoreInput) check() error {
	if in.Domain == (adguid.GUID{}) {
		return ErrNoDomain
	}
	if !groupAllowed(in.Group) {
		return ErrGroupNotAllowed
	}
	if in.Base.DACL.Kind != sd.List || !in.Base.HasOwner {
		return ErrBaseNotReadable
	}
	return nil
}

var builtinAdministrators = mustSID("S-1-5-32-544")

func mustSID(s string) sid.SID {
	v, err := sid.Parse(s)
	if err != nil {
		panic(err)
	}
	return v
}

// refused trustees: a grant to any of these is the exposure TM-D33 rule 1 forbids (broad principals,
// built-in administrative groups, SYSTEM) and never reaches a plan. Domain-relative privileged and
// broad groups are matched by RID.
var refusedSIDs = map[string]bool{
	"S-1-0-0": true, "S-1-1-0": true, "S-1-3-0": true, "S-1-5-2": true, "S-1-5-4": true, "S-1-5-7": true,
	"S-1-5-11": true, "S-1-5-18": true, "S-1-5-32-544": true, "S-1-5-32-545": true, "S-1-5-32-546": true,
	"S-1-5-32-548": true, "S-1-5-32-549": true, "S-1-5-32-550": true, "S-1-5-32-551": true, "S-1-5-32-554": true,
}

// refusedRIDs: Administrator, Domain Admins, Domain Users, Domain Guests, Domain Computers, Domain
// Controllers, Schema Admins, Enterprise Admins, Group Policy Creator Owners, Read-only DCs.
var refusedRIDs = map[uint32]bool{500: true, 502: true, 512: true, 513: true, 514: true, 515: true, 516: true, 518: true, 519: true, 520: true, 521: true}

func groupAllowed(g sid.SID) bool {
	if g == (sid.SID{}) || refusedSIDs[g.String()] {
		return false
	}
	if dom, ok := g.DomainSID(); ok && dom != (sid.SID{}) {
		t := g.String()
		var rid uint32
		for _, c := range []byte(t[lastDash(t)+1:]) {
			if c < '0' || c > '9' {
				return false
			}
			rid = rid*10 + uint32(c-'0')
		}
		if refusedRIDs[rid] {
			return false
		}
	}
	return true
}

func lastDash(s string) int {
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] == '-' {
			return i
		}
	}
	return -1
}
