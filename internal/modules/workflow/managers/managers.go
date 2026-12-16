// Package managers resolves the dynamic "manager of the target" and "manager of the requester"
// assignees (FR-09; M2d-F1 S2) and answers the pure part of the K4 basis for them. Every doubt about
// a manager sends the item to the stage's fallback, and no account of the initiator chain, tied to
// it, or being the target itself is ever an approver of the item.
package managers

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/authority"
)

// Ref is a directory object: connection and objectGUID, never a DN.
type Ref struct {
	Connection string
	Object     string
}

// Fact is what inventory knows about one object's manager attribute.
type Fact struct {
	Manager *Ref // nil: unset
	// ManagerEnabled is true only when inventory knows the manager's account is enabled.
	ManagerEnabled bool
	ObservedAt     time.Time
	// WrittenBy is the account that last wrote manager; empty when unknown. WrittenAt is when, or a
	// time since which it is known unchanged; zero when neither can be told.
	WrittenBy string
	WrittenAt time.Time
}

// Directory reads facts for a batch of objects. An object with no entry has no known manager.
type Directory interface {
	Managers(ctx context.Context, objects []Ref) (map[Ref]Fact, error)
}

// Account is the console account bound to a directory object.
type Account struct {
	ID      string
	Kind    authority.PrincipalKind
	Enabled bool
}

// Accounts maps directory objects to accounts, in a batch.
type Accounts interface {
	AccountsFor(ctx context.Context, objects []Ref) (map[Ref]Account, error)
}

// Ties is the sock-puppet rule between two accounts, in either direction.
type Ties interface {
	Tied(ctx context.Context, a, b string) (bool, error)
}

// Why an item went to the fallback.
const (
	ReasonOwnPlan            = "set_by_this_operation"
	ReasonITSMRequester      = "itsm_requester"
	ReasonUnset              = "unset"
	ReasonDisabled           = "disabled"
	ReasonNoAccount          = "no_account"
	ReasonSelf               = "self"
	ReasonOwnItem            = "own_item"
	ReasonRecentChainWrite   = "recent_chain_write"
	ReasonRecentUnknownWrite = "recent_unknown_write" // alerts
)

// Source is what a resolved manager was read from.
const Source = "manager attribute"

// Stability windows of the manager attribute (FR-09).
const (
	chainWriteWindow   = 30 * 24 * time.Hour
	unknownWriteWindow = 24 * time.Hour
)

var (
	// ErrNoApprover fails the submission: an item has neither a manager nor a usable fallback.
	ErrNoApprover = errors.New("workflow: no_approver")
	// ErrNotAssigned refuses a decider for items they are not an approver of.
	ErrNotAssigned = errors.New("workflow: not_approver")
	// ErrAssigneeChanged refuses a decision when the recorded assignment no longer holds.
	ErrAssigneeChanged = errors.New("workflow: assignee_changed")
)

// Item is one planned item. Key is its coverage key. Target has an empty Object for an object the
// operation creates.
type Item struct {
	Key    string
	Target Ref
	// ManagerUntouched is true only when the caller has established that the plan does not set this
	// target's manager. The zero value distrusts the attribute.
	ManagerUntouched bool
}

// Request is one stage's resolution.
type Request struct {
	Chain authority.Chain
	// OfRequester resolves the requester's manager for every item instead of each target's.
	OfRequester bool
	Requester   *Ref // nil for a requester with no directory object
	// RequesterManagerUntouched is ManagerUntouched for the requester.
	RequesterManagerUntouched bool
	ITSM                      bool
	// Barred are further directory objects that are the requester for this purpose and never
	// approve: a ticket's opened-by and requested-for identities (FR-09, FR-20).
	Barred []Ref
	Items                     []Item
	Fallback                  []Account
}

// Assignment is who may decide one item and why. It is recorded on the Request (DM-64.I2).
type Assignment struct {
	Key       string
	Approvers []string // sorted account ids
	Manager   *Ref     // nil when the fallback is used
	Reason    string   // empty when the manager is used
	// What was read, kept even when the manager was not used.
	ObservedAt time.Time
	WrittenBy  string
	WrittenAt  time.Time
}

// Alert reports whether the reason must raise an alert.
func (a Assignment) Alert() bool { return a.Reason == ReasonRecentUnknownWrite }

// Resolver resolves assignees. Now defaults to time.Now.
type Resolver struct {
	Directory Directory
	Accounts  Accounts
	Ties      Ties
	Now       func() time.Time
}

// Resolve returns one Assignment per item, in order, or ErrNoApprover for the whole submission.
func (r Resolver) Resolve(ctx context.Context, q Request) ([]Assignment, error) {
	if q.Chain.Requester.ID == "" || len(q.Items) == 0 {
		return nil, fmt.Errorf("%w: no requester or no items", ErrNoApprover)
	}
	run := &run{r: r, q: q, chain: []string{string(q.Chain.Requester.ID)}, tied: map[string]bool{}, now: time.Now()}
	if r.Now != nil {
		run.now = r.Now()
	}
	for _, p := range q.Chain.Via {
		run.chain = append(run.chain, string(p.ID))
	}
	if err := run.load(ctx); err != nil {
		return nil, err
	}
	out := make([]Assignment, 0, len(q.Items))
	for _, it := range q.Items {
		a, err := run.item(ctx, it)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, nil
}

type run struct {
	r        Resolver
	q        Request
	now      time.Time
	chain    []string
	tied     map[string]bool // account id: in the chain or tied to it
	facts    map[Ref]Fact
	accounts map[Ref]Account
}

func (s *run) load(ctx context.Context) error {
	var subjects []Ref
	if s.q.OfRequester {
		if s.q.Requester != nil {
			subjects = []Ref{*s.q.Requester}
		}
	} else {
		for _, it := range s.q.Items {
			if it.Target.Object != "" {
				subjects = append(subjects, it.Target)
			}
		}
	}
	var err error
	if s.facts, err = s.r.Directory.Managers(ctx, subjects); err != nil {
		return fmt.Errorf("workflow: read managers: %w", err)
	}
	var objects []Ref
	for _, it := range s.q.Items {
		if it.Target.Object != "" {
			objects = append(objects, it.Target)
		}
	}
	for _, f := range s.facts {
		if f.Manager != nil {
			objects = append(objects, *f.Manager)
		}
	}
	objects = append(objects, s.q.Barred...)
	if s.accounts, err = s.r.Accounts.AccountsFor(ctx, objects); err != nil {
		return fmt.Errorf("workflow: map managers to accounts: %w", err)
	}
	// A barred identity's account counts as one of the chain, and so do its ties.
	for _, ref := range s.q.Barred {
		if id := s.accounts[ref].ID; id != "" {
			s.chain = append(s.chain, id)
		}
	}
	return nil
}

// ofChain reports whether the account is in the initiator chain or tied to a member of it.
func (s *run) ofChain(ctx context.Context, account string) (bool, error) {
	if v, ok := s.tied[account]; ok {
		return v, nil
	}
	in := slices.Contains(s.chain, account)
	for i := 0; !in && i < len(s.chain); i++ {
		tied, err := s.r.Ties.Tied(ctx, account, s.chain[i])
		if err != nil {
			return false, fmt.Errorf("workflow: tie check: %w", err)
		}
		in = tied
	}
	s.tied[account] = in
	return in, nil
}

func (s *run) item(ctx context.Context, it Item) (Assignment, error) {
	a := Assignment{Key: it.Key}
	subject, untouched := it.Target, it.ManagerUntouched
	if s.q.OfRequester {
		subject, untouched = Ref{}, s.q.RequesterManagerUntouched
		if s.q.Requester != nil {
			subject = *s.q.Requester
		}
	}
	f := s.facts[subject]
	a.ObservedAt, a.WrittenBy, a.WrittenAt = f.ObservedAt, f.WrittenBy, f.WrittenAt
	var target string // the target's own account
	if it.Target.Object != "" {
		target = s.accounts[it.Target].ID
	}
	manager, reason, err := s.manager(ctx, it, f, untouched, target)
	if err != nil {
		return Assignment{}, err
	}
	if reason == "" {
		ref := *f.Manager
		a.Manager, a.Approvers = &ref, []string{manager}
		return a, nil
	}
	a.Reason = reason
	for _, acc := range s.q.Fallback {
		if !eligible(acc) || acc.ID == target {
			continue
		}
		excluded, err := s.ofChain(ctx, acc.ID)
		if err != nil {
			return Assignment{}, err
		}
		if !excluded {
			a.Approvers = append(a.Approvers, acc.ID)
		}
	}
	slices.Sort(a.Approvers)
	a.Approvers = slices.Compact(a.Approvers)
	if len(a.Approvers) == 0 {
		return Assignment{}, fmt.Errorf("%w: %s and no usable fallback", ErrNoApprover, reason)
	}
	return a, nil
}

func eligible(a Account) bool {
	return a.ID != "" && a.Enabled && (a.Kind == authority.Human || a.Kind == authority.DirectoryUser)
}

// manager returns the manager's account, or why the manager cannot be used.
func (s *run) manager(ctx context.Context, it Item, f Fact, untouched bool, target string) (string, string, error) {
	switch {
	case s.q.OfRequester && s.q.ITSM:
		return "", ReasonITSMRequester, nil
	case !untouched:
		return "", ReasonOwnPlan, nil
	case f.Manager == nil:
		return "", ReasonUnset, nil
	case (s.q.Requester != nil && *f.Manager == *s.q.Requester) || slices.Contains(s.q.Barred, *f.Manager):
		return "", ReasonSelf, nil
	case *f.Manager == it.Target:
		return "", ReasonOwnItem, nil
	case !f.ManagerEnabled:
		return "", ReasonDisabled, nil
	}
	acc := s.accounts[*f.Manager]
	if !eligible(acc) {
		return "", ReasonNoAccount, nil
	}
	if acc.ID == target {
		return "", ReasonOwnItem, nil
	}
	self, err := s.ofChain(ctx, acc.ID)
	if err != nil {
		return "", "", err
	}
	if self {
		return "", ReasonSelf, nil
	}
	age := s.now.Sub(f.WrittenAt)
	switch {
	case f.WrittenAt.IsZero() || (f.WrittenBy == "" && age < unknownWriteWindow):
		return "", ReasonRecentUnknownWrite, nil
	case f.WrittenBy != "" && age < chainWriteWindow:
		mine, err := s.ofChain(ctx, f.WrittenBy)
		if err != nil {
			return "", "", err
		}
		if mine {
			return "", ReasonRecentChainWrite, nil
		}
	}
	return acc.ID, "", nil
}

// Authorise is the pure part of the K4 basis: the decider must be an approver of every item behind
// every coverage key.
func Authorise(recorded []Assignment, decider string, coverage []string) error {
	if decider == "" || len(coverage) == 0 {
		return ErrNotAssigned
	}
	byKey := byKey(recorded)
	for _, k := range coverage {
		items := byKey[k]
		if len(items) == 0 {
			return ErrNotAssigned
		}
		for _, a := range items {
			if !slices.Contains(a.Approvers, decider) {
				return ErrNotAssigned
			}
		}
	}
	return nil
}

// Unchanged compares, for the keys being decided, what was recorded with a fresh resolution. A
// different manager or approver set is ErrAssigneeChanged.
func Unchanged(recorded, current []Assignment, coverage []string) error {
	was, is := byKey(recorded), byKey(current)
	same := func(a, b Assignment) bool {
		if (a.Manager == nil) != (b.Manager == nil) || (a.Manager != nil && *a.Manager != *b.Manager) {
			return false
		}
		return slices.Equal(a.Approvers, b.Approvers)
	}
	for _, k := range coverage {
		if len(was[k]) == 0 || !slices.EqualFunc(was[k], is[k], same) {
			return ErrAssigneeChanged
		}
	}
	return nil
}

func byKey(as []Assignment) map[string][]Assignment {
	out := make(map[string][]Assignment, len(as))
	for _, a := range as {
		out[a.Key] = append(out[a.Key], a)
	}
	return out
}
