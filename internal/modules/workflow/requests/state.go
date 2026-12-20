// Package requests is the pure core of the approval-workflow Request (DM-65): its states and
// transitions, the withdraw, resubmit and retry rules, the decision reason rule, the viewer and
// party predicate as a parameterised SQL fragment, box semantics and count rules.
//
// It imports nothing from the platform and touches no database: the store (a later slice) runs the
// fragments built here and persists what these rules allow.
package requests

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

// State is a Request state (FR-24, DM-65 as amended by K10).
type State string

const (
	StateSubmitted   State = "submitted"
	StateInReview    State = "in_review"
	StateInApproval  State = "in_approval"
	StateApproved    State = "approved"
	StateAwaitingRun State = "awaiting_run"
	StateExecuting   State = "executing"
	StateClosed      State = "closed"
	StateRejected    State = "rejected"
	StateCancelled   State = "cancelled"
	StateWithdrawn   State = "withdrawn"
	StateExpired     State = "expired"
)

// Outcome is how a closed Request ended. It is empty for every state but closed.
type Outcome string

const (
	OutcomeNone      Outcome = ""
	OutcomeCompleted Outcome = "completed"
	OutcomePartial   Outcome = "partial"
	OutcomeFailed    Outcome = "failed"
)

// MaxReasonLen is the longest reject reason, in characters (FR-14).
const MaxReasonLen = 1000

var openStates = []State{StateSubmitted, StateInReview, StateInApproval, StateApproved, StateAwaitingRun, StateExecuting}

// transitions is the edge set of DM-65 after K10. Every open state may also reach closed and
// cancelled (the K7 completion consumer); executing is entered only from approved or awaiting_run.
var transitions = map[State][]State{
	StateSubmitted:   {StateInReview, StateInApproval, StateRejected, StateCancelled, StateWithdrawn, StateExpired, StateClosed},
	StateInReview:    {StateInReview, StateInApproval, StateRejected, StateCancelled, StateWithdrawn, StateExpired, StateClosed},
	StateInApproval:  {StateInApproval, StateApproved, StateRejected, StateCancelled, StateWithdrawn, StateExpired, StateClosed},
	StateApproved:    {StateInApproval, StateAwaitingRun, StateExecuting, StateRejected, StateCancelled, StateWithdrawn, StateExpired, StateClosed},
	StateAwaitingRun: {StateExecuting, StateRejected, StateCancelled, StateWithdrawn, StateExpired, StateClosed},
	StateExecuting:   {StateClosed, StateCancelled},
}

// Typed errors; the API edge maps them to problem types.
var (
	ErrUnknownState      = errors.New("request: unknown state")
	ErrBadTransition     = errors.New("request: transition not allowed")
	ErrReasonRequired    = errors.New("request: a reject needs a reason of 1 to 1000 characters")
	ErrReasonTooLong     = errors.New("request: reason is longer than 1000 characters")
	ErrNotOpen           = errors.New("request: request is not open")
	ErrWithdrawNotAllow  = errors.New("request: withdraw not allowed")
	ErrResubmitNotAllow  = errors.New("request: resubmit not allowed")
	ErrRetryNotAllow     = errors.New("request: retry of failed items not allowed")
	ErrOutcomeMismatch   = errors.New("request: outcome is set only on a closed request")
	ErrNotRequester      = errors.New("request: only the requester may do this")
	ErrWithdrawNeedAdmin = errors.New("request: withdrawing someone else's request needs workflow.admin")
)

// Valid reports whether s is a known state.
func (s State) Valid() bool {
	switch s {
	case StateSubmitted, StateInReview, StateInApproval, StateApproved, StateAwaitingRun, StateExecuting,
		StateClosed, StateRejected, StateCancelled, StateWithdrawn, StateExpired:
		return true
	}
	return false
}

// Open reports whether the Request has not ended: a decision, withdrawal or expiry may still apply.
func (s State) Open() bool {
	for _, o := range openStates {
		if s == o {
			return true
		}
	}
	return false
}

// OpenStates returns the open states, for the SQL fragments and the drain on switch-off. The
// result is a copy.
func OpenStates() []State { return append([]State(nil), openStates...) }

// Awaiting reports whether an assignee may decide in this state (the to-approve box).
func (s State) Awaiting() bool {
	return s == StateInReview || s == StateInApproval || s == StateAwaitingRun
}

// CanTransition reports whether from to to is an edge of the state machine.
func CanTransition(from, to State) bool {
	for _, t := range transitions[from] {
		if t == to {
			return true
		}
	}
	return false
}

// Transition returns to when the edge is allowed, else a typed error.
func Transition(from, to State) (State, error) {
	if !from.Valid() || !to.Valid() {
		return from, fmt.Errorf("%w: %q to %q", ErrUnknownState, from, to)
	}
	if !CanTransition(from, to) {
		return from, fmt.Errorf("%w: %s to %s", ErrBadTransition, from, to)
	}
	return to, nil
}

// Snapshot is the part of a Request the rules read.
type Snapshot struct {
	State   State
	Outcome Outcome
}

// Validate checks the state and outcome pair: closed carries a known outcome, no other state does.
func (r Snapshot) Validate() error {
	if !r.State.Valid() {
		return fmt.Errorf("%w: %q", ErrUnknownState, r.State)
	}
	switch {
	case r.State == StateClosed && (r.Outcome == OutcomeCompleted || r.Outcome == OutcomePartial || r.Outcome == OutcomeFailed):
		return nil
	case r.State != StateClosed && r.Outcome == OutcomeNone:
		return nil
	}
	return ErrOutcomeMismatch
}

// Decision is a party decision on a stage.
type Decision string

const (
	DecisionApprove Decision = "approve"
	DecisionReject  Decision = "reject"
	DecisionPass    Decision = "pass"
)

// NormaliseReason trims the reason and enforces FR-14: a reject needs 1 to 1,000 characters (runes,
// after trimming, so blank is empty); other decisions take no mandatory reason, but an over-long
// one is still refused so the stored comment is bounded. The trimmed text is returned.
func NormaliseReason(d Decision, reason string) (string, error) {
	r := strings.TrimSpace(reason)
	n := utf8.RuneCountInString(r)
	if n > MaxReasonLen {
		return "", ErrReasonTooLong
	}
	if d == DecisionReject && n == 0 {
		return "", ErrReasonRequired
	}
	return r, nil
}

// Withdrawer says who withdraws.
type Withdrawer struct {
	IsRequester bool
	IsAdmin     bool // holds workflow.admin (or is tenant-owner)
}

// WithdrawTarget is what a withdraw does: the Request's new state and the Operation's end. The
// requester cancels the Operation (state cancelled); an admin goes through ExpireRequest
// withdrawn_by_admin (Operation rejected, Request withdrawn), FR-15.
type WithdrawTarget struct {
	To           State
	ViaKernelK5  bool   // true: ExpireRequest with ExpireReason
	ExpireReason string // "withdrawn_by_admin" when ViaKernelK5
}

// Withdraw decides a withdrawal. Only an open Request, and not one already executing, may be withdrawn.
// The requester's own withdrawal wins when the actor is both.
func Withdraw(r Snapshot, w Withdrawer) (WithdrawTarget, error) {
	if err := r.Validate(); err != nil {
		return WithdrawTarget{}, err
	}
	if !r.State.Open() {
		return WithdrawTarget{}, ErrNotOpen
	}
	if r.State == StateExecuting {
		return WithdrawTarget{}, fmt.Errorf("%w: already executing", ErrWithdrawNotAllow)
	}
	switch {
	case w.IsRequester:
		return WithdrawTarget{To: StateCancelled}, nil
	case w.IsAdmin:
		return WithdrawTarget{To: StateWithdrawn, ViaKernelK5: true, ExpireReason: "withdrawn_by_admin"}, nil
	}
	return WithdrawTarget{}, ErrWithdrawNeedAdmin
}

// CanResubmit reports whether "Edit and resubmit" applies: a rejected or expired Request, by its
// requester (FR-14). The resubmission is a new linked Request; the old one is not changed.
func CanResubmit(r Snapshot, isRequester bool) error {
	if err := r.Validate(); err != nil {
		return err
	}
	if !isRequester {
		return ErrNotRequester
	}
	if r.State != StateRejected && r.State != StateExpired {
		return fmt.Errorf("%w: state %s", ErrResubmitNotAllow, r.State)
	}
	return nil
}

// CanRetryFailedItems reports whether "Retry failed items" applies: a closed Request with outcome
// partial or failed, by its requester (FR-14, DM-65 I2). It creates a new linked Operation that
// passes the gate again; the old Request is not changed.
func CanRetryFailedItems(r Snapshot, isRequester bool) error {
	if err := r.Validate(); err != nil {
		return err
	}
	if !isRequester {
		return ErrNotRequester
	}
	if r.State != StateClosed || (r.Outcome != OutcomePartial && r.Outcome != OutcomeFailed) {
		return fmt.Errorf("%w: state %s outcome %q", ErrRetryNotAllow, r.State, r.Outcome)
	}
	return nil
}

// OperationEvent is a kernel Operation lifecycle event the completion consumer reads (K7).
type OperationEvent string

const (
	OpStarted   OperationEvent = "operation.started"
	OpCompleted OperationEvent = "operation.completed"
	OpCancelled OperationEvent = "operation.cancelled"
	OpRejected  OperationEvent = "operation.rejected"
)

// ResultPlanFailed is the completion event's result detail for an operation whose plan failed: no step
// ran, so the counts say nothing.
const ResultPlanFailed = "plan_failed"

// OperationResult is how a finished Operation ended: the event's result detail and the item counts.
type OperationResult struct {
	Result            string
	Succeeded, Failed int
}

// FromOperation maps an Operation event to the Request's next state and outcome (FR-24). It
// returns the current state unchanged and false when the Request already ended or the edge does
// not apply (a repeated event is a no-op, so the consumer is idempotent).
func FromOperation(cur State, ev OperationEvent, res OperationResult) (State, Outcome, bool) {
	var to State
	out := OutcomeNone
	switch ev {
	case OpStarted:
		to = StateExecuting
	case OpCancelled:
		to = StateCancelled
	case OpRejected:
		to = StateRejected
	case OpCompleted:
		to = StateClosed
		switch {
		case res.Result == ResultPlanFailed:
			out = OutcomeFailed
		case res.Failed == 0:
			out = OutcomeCompleted
		case res.Succeeded == 0:
			out = OutcomeFailed
		default:
			out = OutcomePartial
		}
	default:
		return cur, OutcomeNone, false
	}
	if !cur.Open() || cur == to || !CanTransition(cur, to) {
		return cur, OutcomeNone, false
	}
	return to, out, true
}
