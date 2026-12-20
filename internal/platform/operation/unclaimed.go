package operation

import "fmt"

// refuseUnclaimedITSM fails closed on every approval of an ITSM-originated operation: the claimed
// identities behind the ticket (ADR-0005 amendment M2d-F1, K3, Chain.Claimed) are not recorded yet,
// so the approver cannot be shown not to be one of them. M2d-F4 removes this together with adding
// Claimed and its account resolver.
func refuseUnclaimedITSM(op opRecord) error {
	if op.Origin == OriginITSM {
		return fmt.Errorf("%w: claimed identities of an ITSM request cannot be checked", ErrNotApprover)
	}
	return nil
}
