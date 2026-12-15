package operation

import (
	"errors"
	"fmt"
)

// ExpireReason is why the system path expires an operation awaiting a Request's approval (ADR-0005,
// Amendment 2026-12-09 (M2d-F1), K5). There are exactly six.
type ExpireReason string

// The six K5 reasons.
const (
	ExpireExpired          ExpireReason = "expired"
	ExpireSLA              ExpireReason = "sla"
	ExpireWithdrawnByAdmin ExpireReason = "withdrawn_by_admin"
	ExpireSourceChanged    ExpireReason = "source_changed"
	ExpireSourceClosed     ExpireReason = "source_closed"
	ExpireFeatureDisabled  ExpireReason = "feature_disabled"
)

// ExpireReasons lists the six reasons.
func ExpireReasons() []ExpireReason {
	return []ExpireReason{ExpireExpired, ExpireSLA, ExpireWithdrawnByAdmin, ExpireSourceChanged, ExpireSourceClosed, ExpireFeatureDisabled}
}

// ExpireActor says who the audit record names as the actor of an expiry.
type ExpireActor string

// Audit actors of an expiry.
const (
	// ExpireActorSystem: the system principal is the actor and the mechanism.
	ExpireActorSystem ExpireActor = "system"
	// ExpireActorHuman: the human who acted is the actor; the system is only the mechanism.
	ExpireActorHuman ExpireActor = "human"
)

// Errors of the expiry rules. Callers match them with errors.Is.
var (
	ErrExpireReason   = errors.New("operation: unknown expiry reason")
	ErrExpireRef      = errors.New("operation: expiry request reference does not match the operation")
	ErrExpireSource   = errors.New("operation: source expiry refused")
	ErrExpireNotAwait = errors.New("operation: operation is not awaiting approval")
)

// Actor returns the audit actor rule of the reason: the human for withdrawn_by_admin, the system
// principal for every other reason. ok is false for a reason outside the six.
func (r ExpireReason) Actor() (a ExpireActor, ok bool) {
	switch r {
	case ExpireWithdrawnByAdmin:
		return ExpireActorHuman, true
	case ExpireExpired, ExpireSLA, ExpireSourceChanged, ExpireSourceClosed, ExpireFeatureDisabled:
		return ExpireActorSystem, true
	}
	return "", false
}

// isSource reports the two reasons raised by an external ticket source.
func (r ExpireReason) isSource() bool { return r == ExpireSourceChanged || r == ExpireSourceClosed }

// ExpireFacts are the facts of the operation the rule table reads. The store form fills them under
// the row lock; the pure rules do not read the store.
type ExpireFacts struct {
	RequestRef         string // the operation's request_ref; empty when it has none
	AwaitingApproval   bool
	Queued             bool
	Origin             string
	ExternalConnection string // the connection of the operation's external_ref; empty when none
}

// ExpireCall is what the caller supplies.
type ExpireCall struct {
	Reason     ExpireReason
	RequestRef string
	// Connection is the caller's connection ID; only the source reasons use it.
	Connection string
}

// expireOriginITSM is the Origin a source expiry accepts (K8 adds the exported OriginITSM).
const expireOriginITSM = "itsm"

// checkExpire applies the K5 rules before any write: a known reason; a request_ref that is present
// and equal to the operation's (an operation with no request_ref is never expired here); the
// operation awaits approval; and for the source reasons Origin is itsm, the external_ref connection
// equals the caller's, and the operation is not queued. It returns the audit actor on success.
func checkExpire(c ExpireCall, f ExpireFacts) (ExpireActor, error) {
	actor, ok := c.Reason.Actor()
	if !ok {
		return "", fmt.Errorf("%w: %q", ErrExpireReason, string(c.Reason))
	}
	if c.RequestRef == "" || f.RequestRef == "" || c.RequestRef != f.RequestRef {
		return "", ErrExpireRef
	}
	if !f.AwaitingApproval {
		return "", ErrExpireNotAwait
	}
	if c.Reason.isSource() {
		if f.Origin != expireOriginITSM || f.Queued || c.Connection == "" || c.Connection != f.ExternalConnection {
			return "", ErrExpireSource
		}
	}
	return actor, nil
}
