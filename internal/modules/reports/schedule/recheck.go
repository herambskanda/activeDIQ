package schedule

import (
	"context"
	"errors"
	"slices"

	"github.com/skenzeriq/activediq/internal/platform/notify/delivery"
	"github.com/skenzeriq/activediq/internal/platform/notify/settings"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// A Delivery waits between the fire that queued it and the relay accepting it, for hours when attempts fail.
// So every attempt checks again, in the transaction that renders it, that the schedule, its owner and the
// recipient still allow the message. A failed check gives the Delivery up (delivery.Refused) with one of
// these codes, or with the fire's own Reason and Pause codes.
const (
	// CodeScheduleGone: the schedule does not exist in this tenant.
	CodeScheduleGone = "schedule_gone"
	// CodeScheduleNotPaused: a pause notice for a schedule that is no longer paused.
	CodeScheduleNotPaused = "schedule_not_paused"
	// CodeOwnerChanged: the schedule's owner is not the one the Delivery was made for, whose read scope
	// the exported files hold.
	CodeOwnerChanged = "owner_changed"
	// CodeRecipientRemoved: the recipient is no longer on the schedule (of a notice: no longer a tenant owner).
	CodeRecipientRemoved = "recipient_removed"
	// CodeDeliveryModeChanged: the Delivery attaches files and the recipient now gets links.
	CodeDeliveryModeChanged = "delivery_mode_changed"
)

func giveUp(code string) error { return delivery.Refused{Code: code} }

// ownerReason checks, at every fire and every send, that the owner can still run the report (AC-31, AC-32):
// the account is active, still holds reports.run and still has a non-empty read scope. "" means yes.
func (e *Env) ownerReason(ctx context.Context, tx store.Tx, tid tenant.ID, s Schedule) (string, error) {
	if ok, err := e.Owners.Active(ctx, tx, tid, s.Owner); err != nil {
		return "", err
	} else if !ok {
		return PauseOwnerDisabled, nil
	}
	err := e.CanWriteActive(ctx, tx, tid, ownerChain(s.Owner))
	var pr *operation.PlanRefusal
	if errors.As(err, &pr) {
		return PauseOwnerLostPerm, nil
	}
	return "", err
}

// externalRefusal is the rule for a recipient whose address is outside the allowed domains (SX-5): an
// account gets links only, the address must be one the owner confirmed, and the owner must still hold the
// authority to send outside the organisation. "" means the message may be sent.
func externalRefusal(rc Recipient, address string, ownerExternal bool, confirmed []string) string {
	switch {
	case rc.Kind == recipientKindAccount && !rc.AsLink:
		return ReasonAccountExternal
	case !slices.Contains(confirmed, address):
		return ReasonBecameExternal
	case !ownerExternal:
		return ReasonOwnerExternal
	}
	return ""
}

// recipient returns the schedule's entry for to. A schedule lists an account or an address once.
func (s Schedule) recipient(to delivery.Recipient) (Recipient, bool) {
	for _, r := range s.Recipients {
		switch {
		case to.Account != "" && r.Kind == recipientKindAccount && r.AccountID == to.Account:
			return r, true
		case to.Address != "" && r.Kind == recipientKindEmail:
			if a, err := CanonicalAddress(r.Address); err == nil && a == to.Address {
				return r, true
			}
		}
	}
	return Recipient{}, false
}

// checkNotice re-checks a pause notice: the schedule is still paused and the account still a tenant owner.
// Whether the account is active and has an address is the dispatcher's own check (delivery.Accounts).
func checkNotice(ctx context.Context, tx store.Tx, tid tenant.ID, s Schedule, d delivery.Delivery) error {
	if s.State != Paused {
		return giveUp(CodeScheduleNotPaused)
	}
	owners, err := (rbac.Owners{}).TenantOwners(ctx, tx, tid)
	if err != nil {
		return err
	}
	if !slices.Contains(owners, d.Recipient.Account) {
		return giveUp(CodeRecipientRemoved)
	}
	return nil
}

// checkDelivery re-checks a scheduled report before it is sent and returns the recipient's entry as it is
// now. An error that is not a delivery.Refused is a failed read: the attempt is retried, nothing is sent.
func (e *Env) checkDelivery(ctx context.Context, tx store.Tx, tid tenant.ID, s Schedule, d delivery.Delivery) (Recipient, error) {
	var none Recipient
	if s.State != Active {
		return none, giveUp(ReasonNotActive)
	}
	if d.RequestedBy != s.Owner {
		return none, giveUp(CodeOwnerChanged)
	}
	if reason, err := e.ownerReason(ctx, tx, tid, s); err != nil {
		return none, err
	} else if reason != "" {
		return none, giveUp(reason)
	}
	rc, ok := s.recipient(d.Recipient)
	if !ok {
		return none, giveUp(CodeRecipientRemoved)
	}
	if d.Variables["mode"] != "link" && rc.AsLink {
		return none, giveUp(CodeDeliveryModeChanged)
	}
	address := rc.Address
	if rc.Kind == recipientKindAccount {
		if ok, err := e.Owners.Active(ctx, tx, tid, rc.AccountID); err != nil {
			return none, err
		} else if !ok {
			return none, giveUp(ReasonRecipientInactive)
		}
		var err error
		if address, err = e.Accounts.MailAddress(ctx, tx, rc.AccountID); errors.Is(err, delivery.ErrNoAddress) {
			return none, giveUp(ReasonNoAddress)
		} else if err != nil {
			return none, err
		}
	}
	cfg, err := (settings.Store{}).Get(ctx, tx)
	if err != nil {
		return none, err
	}
	a, class, err := cfg.ClassifyString(address)
	if err != nil {
		return none, giveUp(ReasonNoAddress)
	}
	if class == settings.External {
		ownerExt, err := e.allow(ctx, tid, ownerChain(s.Owner), e.Perm.DeliverExternal)
		if err != nil {
			return none, err
		}
		if reason := externalRefusal(rc, a.String(), ownerExt, s.ConfirmedExternal); reason != "" {
			return none, giveUp(reason)
		}
	}
	return rc, nil
}
