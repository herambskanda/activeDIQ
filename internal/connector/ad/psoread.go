package ad

import (
	"context"

	"github.com/skenzeriq/activediq/internal/directory/attr/guid"
	"github.com/skenzeriq/activediq/internal/directory/dn"
	"github.com/skenzeriq/activediq/internal/directory/sd"
)

// PSOSetEvidence is what the PSO reader knows about the Password Settings Container of one domain
// (LAB-PS-12). A DC answers a search the caller may not read with zero entries and no error, so an empty
// listing never proves "no PSOs": the set may be called read only when Returned > 0 or ListProven.
type PSOSetEvidence struct {
	// Returned is the number of children the container showed this identity, capped at PSOReadLimit.
	Returned uint32
	// Capped is set when the container held more than PSOReadLimit children.
	Capped bool
	// ListProven is set only when the container's DACL was read and evaluated for the bind identity's
	// full token and grants it List Contents (the right a one-level search needs). It is not proof of
	// Read Property on each PSO: a PSO the identity can list but not read is not in Returned either, and
	// the caller must not treat ListProven as "every PSO was seen".
	ListProven bool
	// Why names the reason ListProven is false (stable, for logs and the report's reason code).
	Why string
}

// PSOReadLimit bounds the children counted in the container; a domain has tens of PSOs, not thousands.
const PSOReadLimit = 10_000

// Stable Why values.
const (
	PSOWhyContainerNotRead = "container_not_read"
	PSOWhyIdentityUnknown  = "identity_not_read"
	PSOWhyNotGranted       = "list_not_granted"
	PSOWhyUncertain        = "dacl_not_decided"
	PSOWhyListFailed       = "list_failed"
)

// ReadPSOSet counts what the identity sees under CN=Password Settings Container,CN=System,<domain> and
// proves, from the container's DACL and the identity's token, whether an empty listing is trustworthy.
// self is the connection identity (its objectSid and tokenGroups are read from the DC; the token is the
// full one, so a deny on a nested group is seen). Errors that mean "the DC could not be asked"
// (unreachable, canceled) are returned; a container or token that cannot be read is not an error: it
// yields ListProven=false with a Why, never a guess; so does a listing that failed part-way (no partial
// Returned is kept).
func (s *Session) ReadPSOSet(ctx context.Context, domain dn.DN, self dn.ObjectRef) (PSOSetEvidence, error) {
	return readPSOSet(ctx, psoDeps{readDACL: s.ReadDACL, count: s.CountChildren, read: s.Read}, domain, self)
}

// psoDeps is the seam that lets the fail-closed branches be unit-tested without a live DC.
type psoDeps struct {
	readDACL func(context.Context, dn.ObjectRef) (guid.GUID, sd.SD, error)
	count    func(context.Context, dn.ObjectRef, uint32) (uint32, bool, error)
	read     func(context.Context, dn.ObjectRef, []string, ReadOptions) (*Entry, error)
}

func readPSOSet(ctx context.Context, d psoDeps, domain dn.DN, self dn.ObjectRef) (PSOSetEvidence, error) {
	if domain.Len() == 0 {
		return PSOSetEvidence{}, fail(CodeInvalidArgument, "domain head required", nil)
	}
	sys, err := dn.Child(domain, dn.CN, "System")
	if err != nil {
		return PSOSetEvidence{}, fail(CodeInvalidArgument, "domain head", err)
	}
	cont, err := dn.Child(sys, dn.CN, "Password Settings Container")
	if err != nil {
		return PSOSetEvidence{}, fail(CodeInvalidArgument, "domain head", err)
	}
	ref := dn.DNRef(cont)

	var ev PSOSetEvidence
	_, desc, derr := d.readDACL(ctx, ref)
	if derr != nil && transportCode(derr) {
		return PSOSetEvidence{}, derr
	}
	if derr != nil {
		ev.Why = PSOWhyContainerNotRead
	}

	// The listing is read whatever the DACL says: PSOs that come back are real. Only the proof of
	// "nothing more to see" depends on the DACL.
	n, capped, cerr := d.count(ctx, ref, PSOReadLimit)
	switch {
	case cerr == nil:
		ev.Returned, ev.Capped = n, capped
	case transportCode(cerr):
		return PSOSetEvidence{}, cerr
	default:
		// Size/time limit, referral, insufficient access, partial page: the listing proves nothing.
		return PSOSetEvidence{Why: PSOWhyListFailed}, nil
	}

	if derr != nil {
		return ev, nil
	}
	tok, err := d.read(ctx, self, []string{"objectSid", "tokenGroups"}, ReadOptions{})
	if err != nil {
		if transportCode(err) {
			return PSOSetEvidence{}, err
		}
		ev.Why = PSOWhyIdentityUnknown
		return ev, nil
	}
	sids, serr := tok.SIDs("objectSid")
	groups, gerr := tok.SIDs("tokenGroups")
	if serr != nil || gerr != nil || len(sids) != 1 {
		ev.Why = PSOWhyIdentityUnknown
		return ev, nil
	}
	res := sd.Grants(sd.PrincipalFromToken(sids[0], groups), sd.Right{Mask: sd.MaskListContents}, desc)
	switch {
	case res.Decision == sd.No:
		ev.Why = PSOWhyNotGranted
	case res.Decision != sd.Yes || res.Incomplete || res.Anomalous:
		ev.Why = PSOWhyUncertain
	default:
		ev.ListProven = true
	}
	return ev, nil
}

func transportCode(err error) bool {
	c := CodeOf(err)
	return c == CodeUnreachable || c == CodeCanceled
}
