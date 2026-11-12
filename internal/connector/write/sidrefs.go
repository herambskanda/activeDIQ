package write

import (
	"errors"

	"github.com/skenzeriq/activediq/internal/connector/ad"
	"github.com/skenzeriq/activediq/internal/connector/tier0"
	"github.com/skenzeriq/activediq/internal/directory/attr/guid"
	"github.com/skenzeriq/activediq/internal/directory/attr/sid"
)

// Step 4a of kind 6 (contract §8.10.3, T-1751, TM-D33 rule 8): the deleted target's objectSid and
// each sIDHistory value are compared, by binary SID equality, with the reference set of the same
// step-7 snapshot: trustee and owner SIDs of the C17 and C19 objects, RBCD trustees of the DCs and
// the SIDs of the C13 groups. The set is built on the pinned DC from live reads (tier0.ADSet.SIDRefs);
// nothing comes from the request or the server's context. Resolution is never consulted: a SID that
// names no live object matches exactly like one that does.

// RefHit is one matched reference, shown to the technician in Plan: the basis of the list that hit,
// the object the reference sits on, the ACE's access mask and object type (zero and nil for an
// owner, a C13 group SID or an RBCD trustee's own mask) and whether the match was the owner.
// Never an SDDL string.
type RefHit struct {
	Basis      Basis
	Object     guid.GUID
	Mask       uint32
	ObjectType *guid.GUID
	Owner      bool
	History    bool // the match was a sIDHistory value, not the objectSid
}

// errNoDCList is a snapshot that found no domain controller: it cannot say (fail closed).
var errNoDCList = errors.New("write: the snapshot holds no domain controller")

// sidReferenceHits returns every reference to the target's SIDs. An error means the snapshot or the
// target's SID attributes cannot say, which the caller treats as tier0 with basis UNKNOWN.
func sidReferenceHits(set *tier0.ADSet, e *ad.Entry) ([]RefHit, error) {
	if set == nil || set.DCCount() == 0 {
		return nil, errNoDCList
	}
	own, err := e.SIDs("objectSid")
	if err != nil {
		return nil, err
	}
	hist, err := e.SIDs("sIDHistory")
	if err != nil {
		return nil, err
	}
	var hits []RefHit
	for _, r := range set.SIDRefs() {
		if hit, ok := matchRef(r, own, false); ok {
			hits = append(hits, hit)
		} else if hit, ok := matchRef(r, hist, true); ok {
			hits = append(hits, hit)
		}
	}
	return hits, nil
}

func matchRef(r tier0.SIDRef, sids []sid.SID, history bool) (RefHit, bool) {
	for _, s := range sids {
		if s == r.Trustee {
			return RefHit{Basis: r.Basis, Object: r.Object, Mask: r.Mask, ObjectType: r.ObjectType, Owner: r.Owner, History: history}, true
		}
	}
	return RefHit{}, false
}

// hitBases is the distinct bases of the hits, in the order of first appearance.
func hitBases(hits []RefHit) []Basis {
	var out []Basis
	for _, h := range hits {
		if !anyBasis(out, h.Basis) {
			out = append(out, h.Basis)
		}
	}
	return out
}
