package requests

import (
	"errors"
	"strconv"
	"strings"
)

// Viewer is the caller as the store sees it. Every store read of Request, item or count rows takes
// one (FW-2): the party predicate is part of the SQL, never a filter applied after the read.
// The zero Viewer is invalid and fails closed.
type Viewer struct {
	Tenant    string
	Principal string // the account id of the signed-in human
	Admin     bool   // holds workflow.admin; widens visibility only, never decides
}

// Valid reports whether the viewer names a tenant and a principal.
func (v Viewer) Valid() bool { return v.Tenant != "" && v.Principal != "" }

// Box is one list of the /requests page.
type Box string

const (
	BoxToApprove Box = "to-approve"
	BoxMine      Box = "mine"
	BoxAll       Box = "all"
	// BoxAttention holds the Requests with a failed-change alert the viewer has not acknowledged (FR-35).
	BoxAttention Box = "attention"
)

// Typed errors for the handler to map: ErrForbidden is 403 forbidden (the all box without
// workflow.admin); ErrBadBox is a 400.
var (
	ErrInvalidViewer = errors.New("requests: invalid viewer")
	ErrForbidden     = errors.New("requests: forbidden")
	ErrBadBox        = errors.New("requests: unknown box")
)

// Columns names the store columns the fragments refer to. The values are compile-time constants of
// the store, never request input; placeholders carry every value.
type Columns struct {
	Tenant          string // tenant_id
	State           string // state
	Requester       string // requester_id
	CurrentAssignee string // current_assignees, an array of principal ids
	FormerAssignee  string // former_assignees, an array of principal ids
}

// DefaultColumns are the column names of workflow_requests.
var DefaultColumns = Columns{
	Tenant: "tenant_id", State: "state", Requester: "requester_id",
	CurrentAssignee: "current_assignees", FormerAssignee: "former_assignees",
}

// Fragment is a SQL boolean expression with its arguments. Placeholders are numbered from the
// start offset the caller gave; Args holds the values in placeholder order.
type Fragment struct {
	SQL  string
	Args []any
}

type builder struct {
	sb   strings.Builder
	args []any
	next int
}

// ph appends the value and writes its placeholder.
func (b *builder) ph(v any) {
	b.args = append(b.args, v)
	b.sb.WriteString("$")
	b.sb.WriteString(strconv.Itoa(b.next))
	b.next++
}

// lit writes constant SQL text and column names, piece by piece, never joined by concatenation.
func (b *builder) lit(parts ...string) {
	for _, s := range parts {
		b.sb.WriteString(s)
	}
}

func (b *builder) frag() Fragment { return Fragment{SQL: b.sb.String(), Args: b.args} }

// PartyPredicate is the FR-25 filter: the tenant, and the viewer is the requester, a current or a
// former assignee, or holds workflow.admin. first is the number of the first placeholder (1 for a
// query with no earlier arguments). A non-party row is simply not returned, so the handler answers
// 404 identical to a missing id.
func PartyPredicate(v Viewer, c Columns, first int) (Fragment, error) {
	if !v.Valid() {
		return Fragment{}, ErrInvalidViewer
	}
	b := &builder{next: first}
	b.lit("(", c.Tenant, " = ")
	b.ph(v.Tenant)
	if v.Admin {
		b.lit(")")
		return b.frag(), nil
	}
	b.lit(" AND (", c.Requester, " = ")
	b.ph(v.Principal)
	b.lit(" OR ")
	b.ph(v.Principal)
	b.lit(" = ANY(", c.CurrentAssignee, ") OR ")
	b.ph(v.Principal)
	b.lit(" = ANY(", c.FormerAssignee, ")))")
	return b.frag(), nil
}

// BoxPredicate is the party predicate narrowed to a box. to-approve is the current assignee of a
// Request awaiting a decision; mine is the requester; all needs workflow.admin (else ErrForbidden).
// A viewer never sees a box wider than the party predicate allows.
func BoxPredicate(v Viewer, box Box, c Columns, first int) (Fragment, error) {
	party, err := PartyPredicate(v, c, first)
	if err != nil {
		return Fragment{}, err
	}
	b := &builder{next: first + len(party.Args)}
	b.lit(party.SQL)
	switch box {
	case BoxAll:
		if !v.Admin {
			return Fragment{}, ErrForbidden
		}
		return party, nil
	case BoxMine:
		b.lit(" AND ", c.Requester, " = ")
		b.ph(v.Principal)
	case BoxToApprove:
		b.lit(" AND ")
		b.ph(v.Principal)
		b.lit(" = ANY(", c.CurrentAssignee, ") AND ", c.State, " = ANY(")
		b.ph(awaitingStrings())
		b.lit(")")
	case BoxAttention:
		b.lit(" AND EXISTS (SELECT 1 FROM public.workflow_failure_alerts f WHERE f.tenant_id = workflow_requests.", c.Tenant,
			" AND f.request_id = workflow_requests.id AND f.acknowledged_at IS NULL AND f.recipient_account_id::text = ")
		b.ph(v.Principal)
		b.lit(")")
	default:
		return Fragment{}, ErrBadBox
	}
	f := b.frag()
	f.Args = append(append([]any(nil), party.Args...), f.Args...)
	return f, nil
}

// VisibleBoxes lists the boxes the viewer may see and count: all only for workflow.admin.
func VisibleBoxes(v Viewer) []Box {
	if v.Admin {
		return []Box{BoxToApprove, BoxMine, BoxAll}
	}
	return []Box{BoxToApprove, BoxMine}
}

// ParseBox reads the box query value; empty means to-approve.
func ParseBox(s string) (Box, error) {
	switch Box(s) {
	case "":
		return BoxToApprove, nil
	case BoxToApprove, BoxMine, BoxAll, BoxAttention:
		return Box(s), nil
	}
	return "", ErrBadBox
}

func awaitingStrings() []string {
	return []string{string(StateInReview), string(StateInApproval), string(StateAwaitingRun)}
}

// MaxNeedsYouLinks is how many deep links the Needs-you component, the nav badge and the Home tile show (AC-49).
const MaxNeedsYouLinks = 5

// NeedsYou is what the Needs-you component, nav badge and Home tile render.
type NeedsYou struct {
	Count   int
	LinkIDs []string // up to MaxNeedsYouLinks Request ids, newest wait first as the store ordered them
	Visible bool     // false when Count is 0: nothing is shown
}

// NeedsYouFrom applies the count rules: the count is the viewer's to-approve total (not capped), the
// links are the first five ids, and zero shows nothing. A negative count is treated as zero.
func NeedsYouFrom(total int, ids []string) NeedsYou {
	if total <= 0 {
		return NeedsYou{}
	}
	if len(ids) > MaxNeedsYouLinks {
		ids = ids[:MaxNeedsYouLinks]
	}
	return NeedsYou{Count: total, LinkIDs: append([]string(nil), ids...), Visible: true}
}

// BoxCounts holds the per-box counts the viewer may see; a box the viewer may not see is absent.
type BoxCounts map[Box]int

// CountsFor keeps only the boxes the viewer may see, so a non-admin never receives the all count.
func CountsFor(v Viewer, raw map[Box]int) BoxCounts {
	out := BoxCounts{}
	for _, b := range VisibleBoxes(v) {
		if n, ok := raw[b]; ok && n > 0 {
			out[b] = n
		} else if ok {
			out[b] = 0
		}
	}
	return out
}
