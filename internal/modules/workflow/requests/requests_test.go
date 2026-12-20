package requests

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestTransitions(t *testing.T) {
	ok := [][2]State{
		{StateSubmitted, StateInApproval}, {StateInApproval, StateApproved}, {StateApproved, StateInApproval},
		{StateApproved, StateAwaitingRun}, {StateAwaitingRun, StateExecuting}, {StateExecuting, StateClosed},
		{StateInApproval, StateRejected}, {StateInReview, StateWithdrawn}, {StateSubmitted, StateExpired},
		{StateExecuting, StateCancelled}, {StateSubmitted, StateClosed},
	}
	for _, e := range ok {
		if _, err := Transition(e[0], e[1]); err != nil {
			t.Errorf("%s to %s: %v", e[0], e[1], err)
		}
	}
	bad := [][2]State{
		{StateRejected, StateInApproval}, {StateClosed, StateExecuting}, {StateExpired, StateApproved},
		{StateWithdrawn, StateCancelled}, {StateExecuting, StateWithdrawn}, {StateInApproval, StateSubmitted},
		{StateSubmitted, StateExecuting}, {StateExecuting, StateRejected},
	}
	for _, e := range bad {
		if _, err := Transition(e[0], e[1]); !errors.Is(err, ErrBadTransition) {
			t.Errorf("%s to %s: err = %v, want ErrBadTransition", e[0], e[1], err)
		}
	}
	if _, err := Transition("nope", StateClosed); !errors.Is(err, ErrUnknownState) {
		t.Errorf("unknown state: %v", err)
	}
}

func TestEndedStatesAreTerminal(t *testing.T) {
	for _, s := range []State{StateClosed, StateRejected, StateCancelled, StateWithdrawn, StateExpired} {
		if s.Open() {
			t.Errorf("%s reported open", s)
		}
		for _, to := range []State{StateSubmitted, StateInReview, StateInApproval, StateApproved, StateAwaitingRun, StateExecuting, StateClosed, StateRejected, StateCancelled, StateWithdrawn, StateExpired} {
			if CanTransition(s, to) {
				t.Errorf("terminal %s leaves to %s", s, to)
			}
		}
	}
}

func TestRejectRequiresReason(t *testing.T) {
	long := strings.Repeat("é", MaxReasonLen)
	tests := []struct {
		name   string
		d      Decision
		reason string
		want   error
	}{
		{"reject empty", DecisionReject, "", ErrReasonRequired},
		{"reject blank", DecisionReject, " \t\n", ErrReasonRequired},
		{"reject one char", DecisionReject, "x", nil},
		{"reject 1000 runes", DecisionReject, long, nil},
		{"reject 1001 runes", DecisionReject, long + "x", ErrReasonTooLong},
		{"approve no reason", DecisionApprove, "", nil},
		{"pass no reason", DecisionPass, "", nil},
		{"approve too long", DecisionApprove, long + "x", ErrReasonTooLong},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NormaliseReason(tc.d, tc.reason)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
	if got, _ := NormaliseReason(DecisionReject, "  no  "); got != "no" {
		t.Fatalf("not trimmed: %q", got)
	}
}

func TestWithdraw(t *testing.T) {
	tests := []struct {
		name string
		r    Snapshot
		w    Withdrawer
		want WithdrawTarget
		err  error
	}{
		{"requester cancels", Snapshot{State: StateInApproval}, Withdrawer{IsRequester: true}, WithdrawTarget{To: StateCancelled}, nil},
		{"admin withdraws via K5", Snapshot{State: StateAwaitingRun}, Withdrawer{IsAdmin: true},
			WithdrawTarget{To: StateWithdrawn, ViaKernelK5: true, ExpireReason: "withdrawn_by_admin"}, nil},
		{"requester who is admin cancels", Snapshot{State: StateSubmitted}, Withdrawer{IsRequester: true, IsAdmin: true}, WithdrawTarget{To: StateCancelled}, nil},
		{"stranger refused", Snapshot{State: StateInApproval}, Withdrawer{}, WithdrawTarget{}, ErrWithdrawNeedAdmin},
		{"closed not open", Snapshot{State: StateClosed, Outcome: OutcomeCompleted}, Withdrawer{IsRequester: true}, WithdrawTarget{}, ErrNotOpen},
		{"rejected not open", Snapshot{State: StateRejected}, Withdrawer{IsAdmin: true}, WithdrawTarget{}, ErrNotOpen},
		{"executing refused", Snapshot{State: StateExecuting}, Withdrawer{IsRequester: true}, WithdrawTarget{}, ErrWithdrawNotAllow},
		{"bad outcome", Snapshot{State: StateInApproval, Outcome: OutcomeFailed}, Withdrawer{IsRequester: true}, WithdrawTarget{}, ErrOutcomeMismatch},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Withdraw(tc.r, tc.w)
			if !errors.Is(err, tc.err) || got != tc.want {
				t.Fatalf("got %+v, %v; want %+v, %v", got, err, tc.want, tc.err)
			}
		})
	}
}

func TestResubmitAndRetry(t *testing.T) {
	closed := func(o Outcome) Snapshot { return Snapshot{State: StateClosed, Outcome: o} }
	resub := []struct {
		name string
		r    Snapshot
		req  bool
		err  error
	}{
		{"rejected", Snapshot{State: StateRejected}, true, nil},
		{"expired", Snapshot{State: StateExpired}, true, nil},
		{"not requester", Snapshot{State: StateRejected}, false, ErrNotRequester},
		{"withdrawn not offered", Snapshot{State: StateWithdrawn}, true, ErrResubmitNotAllow},
		{"open not offered", Snapshot{State: StateInApproval}, true, ErrResubmitNotAllow},
		{"closed failed not offered", closed(OutcomeFailed), true, ErrResubmitNotAllow},
	}
	for _, tc := range resub {
		t.Run("resubmit "+tc.name, func(t *testing.T) {
			if err := CanResubmit(tc.r, tc.req); !errors.Is(err, tc.err) {
				t.Fatalf("err = %v, want %v", err, tc.err)
			}
		})
	}
	retry := []struct {
		name string
		r    Snapshot
		req  bool
		err  error
	}{
		{"partial", closed(OutcomePartial), true, nil},
		{"failed", closed(OutcomeFailed), true, nil},
		{"completed", closed(OutcomeCompleted), true, ErrRetryNotAllow},
		{"rejected", Snapshot{State: StateRejected}, true, ErrRetryNotAllow},
		{"not requester", closed(OutcomeFailed), false, ErrNotRequester},
		{"closed without outcome", Snapshot{State: StateClosed}, true, ErrOutcomeMismatch},
	}
	for _, tc := range retry {
		t.Run("retry "+tc.name, func(t *testing.T) {
			if err := CanRetryFailedItems(tc.r, tc.req); !errors.Is(err, tc.err) {
				t.Fatalf("err = %v, want %v", err, tc.err)
			}
		})
	}
}

func TestFromOperation(t *testing.T) {
	tests := []struct {
		name string
		cur  State
		ev   OperationEvent
		res  OperationResult
		to   State
		out  Outcome
		ok   bool
	}{
		{"started", StateApproved, OpStarted, OperationResult{}, StateExecuting, OutcomeNone, true},
		{"started again is no-op", StateExecuting, OpStarted, OperationResult{}, StateExecuting, OutcomeNone, false},
		{"completed all", StateExecuting, OpCompleted, OperationResult{Succeeded: 5}, StateClosed, OutcomeCompleted, true},
		{"completed partial", StateExecuting, OpCompleted, OperationResult{Succeeded: 3, Failed: 2}, StateClosed, OutcomePartial, true},
		{"completed failed", StateExecuting, OpCompleted, OperationResult{Failed: 2}, StateClosed, OutcomeFailed, true},
		{"plan_failed closes from open state", StateApproved, OpCompleted, OperationResult{Failed: 1}, StateClosed, OutcomeFailed, true},
		{"cancelled by withdrawal", StateInApproval, OpCancelled, OperationResult{}, StateCancelled, OutcomeNone, true},
		{"event after end ignored", StateRejected, OpCompleted, OperationResult{Succeeded: 1}, StateRejected, OutcomeNone, false},
		{"unknown event", StateApproved, "operation.weird", OperationResult{}, StateApproved, OutcomeNone, false},
		{"started before approval has no edge", StateInApproval, OpStarted, OperationResult{}, StateInApproval, OutcomeNone, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			to, out, ok := FromOperation(tc.cur, tc.ev, tc.res)
			if to != tc.to || out != tc.out || ok != tc.ok {
				t.Fatalf("got %s %q %v, want %s %q %v", to, out, ok, tc.to, tc.out, tc.ok)
			}
		})
	}
}

func TestInvalidViewerFailsClosed(t *testing.T) {
	for _, v := range []Viewer{{}, {Tenant: "t"}, {Principal: "p"}} {
		if _, err := PartyPredicate(v, DefaultColumns, 1); !errors.Is(err, ErrInvalidViewer) {
			t.Errorf("%+v: %v", v, err)
		}
		if _, err := BoxPredicate(v, BoxMine, DefaultColumns, 1); !errors.Is(err, ErrInvalidViewer) {
			t.Errorf("box %+v: %v", v, err)
		}
	}
}

func TestPartyPredicate(t *testing.T) {
	v := Viewer{Tenant: "t1", Principal: "u1"}
	f, err := PartyPredicate(v, DefaultColumns, 3)
	if err != nil {
		t.Fatal(err)
	}
	wantSQL := "(tenant_id = $3 AND (requester_id = $4 OR $5 = ANY(current_assignees) OR $6 = ANY(former_assignees)))"
	if f.SQL != wantSQL || !reflect.DeepEqual(f.Args, []any{"t1", "u1", "u1", "u1"}) {
		t.Fatalf("got %q %v", f.SQL, f.Args)
	}
	// An admin still sees only their own tenant.
	f, err = PartyPredicate(Viewer{Tenant: "t1", Principal: "a", Admin: true}, DefaultColumns, 1)
	if err != nil || f.SQL != "(tenant_id = $1)" || !reflect.DeepEqual(f.Args, []any{"t1"}) {
		t.Fatalf("admin: %q %v %v", f.SQL, f.Args, err)
	}
}

// Hostile values never reach the SQL text: they travel only as arguments.
func TestValuesNeverInSQLText(t *testing.T) {
	hostile := "x'; DROP TABLE workflow_requests;--"
	for _, box := range []Box{BoxToApprove, BoxMine, BoxAttention} {
		f, err := BoxPredicate(Viewer{Tenant: hostile, Principal: hostile}, box, DefaultColumns, 1)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(f.SQL, "DROP") || strings.Contains(f.SQL, "'") {
			t.Fatalf("value in SQL text: %s", f.SQL)
		}
		if n := strings.Count(f.SQL, "$"); n != len(f.Args) {
			t.Fatalf("%d placeholders, %d args in %s", n, len(f.Args), f.SQL)
		}
	}
}

func TestBoxPredicate(t *testing.T) {
	user := Viewer{Tenant: "t", Principal: "u"}
	admin := Viewer{Tenant: "t", Principal: "a", Admin: true}
	mine, err := BoxPredicate(user, BoxMine, DefaultColumns, 1)
	if err != nil || !strings.HasSuffix(mine.SQL, " AND requester_id = $5") || len(mine.Args) != 5 {
		t.Fatalf("mine: %q %v %v", mine.SQL, mine.Args, err)
	}
	ta, err := BoxPredicate(user, BoxToApprove, DefaultColumns, 1)
	if err != nil || !strings.Contains(ta.SQL, "$5 = ANY(current_assignees) AND state = ANY($6)") || len(ta.Args) != 6 {
		t.Fatalf("to-approve: %q %v %v", ta.SQL, ta.Args, err)
	}
	if got := ta.Args[5]; !reflect.DeepEqual(got, []string{"in_review", "in_approval", "awaiting_run"}) {
		t.Fatalf("awaiting states = %v", got)
	}
	if _, err := BoxPredicate(user, BoxAll, DefaultColumns, 1); !errors.Is(err, ErrForbidden) {
		t.Fatalf("all without admin: %v", err)
	}
	all, err := BoxPredicate(admin, BoxAll, DefaultColumns, 1)
	if err != nil || all.SQL != "(tenant_id = $1)" {
		t.Fatalf("all admin: %q %v", all.SQL, err)
	}
	if _, err := BoxPredicate(user, "weird", DefaultColumns, 1); !errors.Is(err, ErrBadBox) {
		t.Fatalf("bad box: %v", err)
	}
}

// A box is never wider than the party predicate: every box fragment starts with it.
func TestBoxIsWithinParty(t *testing.T) {
	v := Viewer{Tenant: "t", Principal: "u"}
	party, _ := PartyPredicate(v, DefaultColumns, 1)
	for _, b := range []Box{BoxToApprove, BoxMine} {
		f, _ := BoxPredicate(v, b, DefaultColumns, 1)
		if !strings.HasPrefix(f.SQL, party.SQL) {
			t.Errorf("%s: %s lacks party predicate", b, f.SQL)
		}
	}
}

func TestParseBoxAndVisibility(t *testing.T) {
	if b, err := ParseBox(""); err != nil || b != BoxToApprove {
		t.Fatalf("default: %v %v", b, err)
	}
	if _, err := ParseBox("ALL"); !errors.Is(err, ErrBadBox) {
		t.Fatalf("case: %v", err)
	}
	if got := VisibleBoxes(Viewer{Tenant: "t", Principal: "u"}); !reflect.DeepEqual(got, []Box{BoxToApprove, BoxMine}) {
		t.Fatalf("user boxes %v", got)
	}
	if got := VisibleBoxes(Viewer{Tenant: "t", Principal: "a", Admin: true}); len(got) != 3 {
		t.Fatalf("admin boxes %v", got)
	}
}

func TestNeedsYouCounts(t *testing.T) {
	ids := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = string(rune('a' + i))
		}
		return out
	}
	tests := []struct {
		name  string
		total int
		ids   []string
		want  NeedsYou
	}{
		{"zero shows nothing", 0, nil, NeedsYou{}},
		{"negative shows nothing", -1, ids(2), NeedsYou{}},
		{"two", 2, ids(2), NeedsYou{Count: 2, LinkIDs: ids(2), Visible: true}},
		{"five", 5, ids(5), NeedsYou{Count: 5, LinkIDs: ids(5), Visible: true}},
		{"twelve: count full, links five", 12, ids(8), NeedsYou{Count: 12, LinkIDs: ids(5), Visible: true}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := NeedsYouFrom(tc.total, tc.ids); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %+v want %+v", got, tc.want)
			}
		})
	}
}

func TestCountsOnlyForVisibleBoxes(t *testing.T) {
	raw := map[Box]int{BoxToApprove: 2, BoxMine: 0, BoxAll: 40}
	got := CountsFor(Viewer{Tenant: "t", Principal: "u"}, raw)
	if _, has := got[BoxAll]; has || got[BoxToApprove] != 2 || len(got) != 2 {
		t.Fatalf("user counts %v", got)
	}
	if got := CountsFor(Viewer{Tenant: "t", Principal: "a", Admin: true}, raw); got[BoxAll] != 40 {
		t.Fatalf("admin counts %v", got)
	}
}
