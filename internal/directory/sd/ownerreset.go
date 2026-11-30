package sd

import (
	"encoding/binary"

	"github.com/skenzeriq/activediq/internal/directory/attr/guid"
)

// ErrOwnerResetBase is returned when the planned DACL cannot be framed for an owner-and-DACL write.
const ErrOwnerResetBase = "sd.owner_reset_encode"

// OwnerResetWrite is a hand-off plan, not a connector write: a self-relative SD whose DACL is the
// planned one and whose owner is SYSTEM (S-1-5-18), meant for a customer administrator who has taken
// ownership of the object and applies it with their own credential and the SD_FLAGS control of
// Control() (owner and DACL, 0x5). It exists for TM-D33's Deleted Objects grant and its removal,
// where the container's owner is reset to SYSTEM after the DACL is edited.
//
// It is a type of its own so the connector's write path, which accepts only DACLWrite (SD-R4), can
// never send it: nothing here widens what activeDIQ itself applies. Only PlanDACLWithSystemOwner
// fills it; the zero value is invalid.
type OwnerResetWrite struct {
	ok         bool
	object     guid.GUID
	baseDigest Digest
	value      []byte
}

// Valid reports whether the plan came from PlanDACLWithSystemOwner.
func (w OwnerResetWrite) Valid() bool { return w.ok }

// ObjectGUID is the object the plan was made for.
func (w OwnerResetWrite) ObjectGUID() guid.GUID { return w.object }

// BaseDigest is the digest of the DACL the plan was made on.
func (w OwnerResetWrite) BaseDigest() Digest { return w.baseDigest }

// Control is the SD_FLAGS control the applier must send: owner and DACL, never the group or SACL.
func (w OwnerResetWrite) Control() LDAPControl {
	c, _ := ReadControl(PartOwner | PartDACL) // owner and DACL never fail
	return c
}

// Value is the self-relative SD: owner SYSTEM, group and SACL absent, DACL present. An invalid
// (zero) plan has no value.
func (w OwnerResetWrite) Value() Raw {
	if !w.ok {
		return nil
	}
	return Raw(append([]byte(nil), w.value...))
}

// PlanDACLWithSystemOwner plans an ACE diff exactly as PlanDACL does (same base, order, lockout and
// stale-base rules; o.Connector is the identity that will apply it) and frames the result with the
// owner set to SYSTEM. There is no owner parameter: SYSTEM is the only owner this plan can name.
func PlanDACLWithSystemOwner(in SD, d ACEDiff, cat RightsCatalog, o ObjectCtx, opt PlanOpts) (OwnerResetWrite, Plan, error) {
	w, plan, err := PlanDACL(in, d, cat, o, opt)
	if err != nil {
		return OwnerResetWrite{}, plan, err
	}
	planned, err := Decode(Raw(w.value))
	if err != nil || planned.DACL.Kind != List {
		return OwnerResetWrite{}, plan, fail(ErrOwnerResetBase)
	}
	owner := mustSID("S-1-5-18").Bytes()
	acl := w.value[sdHeaderLen:]
	out := make([]byte, 0, len(w.value)+len(owner))
	out = append(out, w.value[:sdHeaderLen]...)
	out = append(out, acl...)
	out = append(out, owner...)
	// Control is left as PlanDACL framed it (SR | DP and the planned PD/DI bits); SP, OD and GD stay clear.
	binary.LittleEndian.PutUint32(out[4:], uint32(sdHeaderLen+len(acl)))
	if _, err := Decode(Raw(out)); err != nil {
		return OwnerResetWrite{}, plan, fail(ErrOwnerResetBase)
	}
	return OwnerResetWrite{ok: true, object: w.object, baseDigest: w.baseDigest, value: out}, plan, nil
}
