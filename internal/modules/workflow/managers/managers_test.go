package managers

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/authority"
)

var now = time.Date(2026, 1, 31, 12, 0, 0, 0, time.UTC)

func ref(o string) Ref   { return Ref{Connection: "c", Object: o} }
func refp(o string) *Ref { r := ref(o); return &r }

type dir map[Ref]Fact

func (d dir) Managers(context.Context, []Ref) (map[Ref]Fact, error) { return d, nil }

type accts map[Ref]Account

func (a accts) AccountsFor(context.Context, []Ref) (map[Ref]Account, error) { return a, nil }

type ties struct{ err error }

// Tied ties the account "puppet" to the requester.
func (t ties) Tied(_ context.Context, a, b string) (bool, error) {
	return (a == "puppet" && b == "req") || (a == "req" && b == "puppet"), t.err
}

func human(id string) Account { return Account{ID: id, Kind: authority.Human, Enabled: true} }

func fact(manager string, edit ...func(*Fact)) Fact {
	f := Fact{Manager: refp(manager), ManagerEnabled: true, ObservedAt: now, WrittenAt: now.Add(-60 * 24 * time.Hour)}
	for _, e := range edit {
		e(&f)
	}
	return f
}

func written(by string, ago time.Duration) func(*Fact) {
	return func(f *Fact) { f.WrittenBy, f.WrittenAt = by, now.Add(-ago) }
}

var accounts = accts{
	ref("boss"): human("boss"), ref("requester"): human("req"), ref("puppet"): human("puppet"),
	ref("token"): {ID: "tok", Kind: authority.APIToken, Enabled: true}, ref("t"): human("target"),
}

func request(items ...Item) Request {
	return Request{
		Chain:     authority.Chain{Requester: authority.Principal{ID: "req", Kind: authority.Human}},
		Requester: refp("requester"), Items: items,
		Fallback: []Account{human("fb"), human("req"), human("puppet")},
	}
}

func resolve(t *testing.T, d dir, q Request) ([]Assignment, error) {
	t.Helper()
	return Resolver{Directory: d, Accounts: accounts, Ties: ties{}, Now: func() time.Time { return now }}.Resolve(context.Background(), q)
}

// AC-10, AC-11 and AC-53: who is used and why not.
func Test_manager_fallback_reasons(t *testing.T) {
	day := 24 * time.Hour
	cases := map[string]struct {
		fact   Fact
		byPlan bool
		want   string
	}{
		"manager":            {fact: fact("boss")},
		"unset":              {fact: Fact{}, want: ReasonUnset},
		"disabled":           {fact: fact("boss", func(f *Fact) { f.ManagerEnabled = false }), want: ReasonDisabled},
		"no account":         {fact: fact("nobody"), want: ReasonNoAccount},
		"token account":      {fact: fact("token"), want: ReasonNoAccount},
		"requester":          {fact: fact("requester"), want: ReasonSelf},
		"tied to requester":  {fact: fact("puppet"), want: ReasonSelf},
		"own manager":        {fact: fact("t"), want: ReasonOwnItem},
		"own plan":           {fact: fact("boss"), byPlan: true, want: ReasonOwnPlan},
		"tied write":         {fact: fact("boss", written("puppet", 2*day)), want: ReasonRecentChainWrite},
		"requester write":    {fact: fact("boss", written("req", 29*day)), want: ReasonRecentChainWrite},
		"old chain write":    {fact: fact("boss", written("req", 31*day))},
		"other write":        {fact: fact("boss", written("hr", time.Hour))},
		"unknown fresh":      {fact: fact("boss", written("", 3*time.Hour)), want: ReasonRecentUnknownWrite},
		"unknown old":        {fact: fact("boss", written("", 25*time.Hour))},
		"unknown write time": {fact: fact("boss", func(f *Fact) { f.WrittenAt = time.Time{} }), want: ReasonRecentUnknownWrite},
	}
	for name, c := range cases {
		got, err := resolve(t, dir{ref("t"): c.fact}, request(Item{Key: "k", Target: ref("t"), ManagerUntouched: !c.byPlan}))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		approvers := []string{"fb"}
		if c.want == "" {
			approvers = []string{"boss"}
		}
		a := got[0]
		if a.Reason != c.want || !slices.Equal(a.Approvers, approvers) || (a.Manager != nil) != (c.want == "") ||
			a.Alert() != (c.want == ReasonRecentUnknownWrite) {
			t.Errorf("%s: %+v", name, a)
		}
	}
}

func Test_no_usable_fallback_fails_the_submission(t *testing.T) {
	q := request(Item{Key: "k", Target: ref("t"), ManagerUntouched: true})
	q.Fallback = []Account{human("req"), human("puppet"), human("target"), {ID: "off", Kind: authority.Human}}
	if _, err := resolve(t, dir{}, q); !errors.Is(err, ErrNoApprover) {
		t.Fatalf("got %v", err)
	}
}

func Test_tie_check_error_fails(t *testing.T) {
	boom := errors.New("boom")
	r := Resolver{Directory: dir{ref("t"): fact("boss")}, Accounts: accounts, Ties: ties{err: boom}}
	if _, err := r.Resolve(context.Background(), request(Item{Key: "k", Target: ref("t"), ManagerUntouched: true})); !errors.Is(err, boom) {
		t.Fatalf("got %v", err)
	}
}

func Test_manager_of_requester(t *testing.T) {
	q := request(Item{Key: "k", Target: ref("t"), ManagerUntouched: true})
	q.OfRequester, q.RequesterManagerUntouched = true, true
	d := dir{ref("requester"): fact("boss")}
	got, err := resolve(t, d, q)
	if err != nil || !slices.Equal(got[0].Approvers, []string{"boss"}) {
		t.Fatalf("%+v %v", got, err)
	}
	q.ITSM = true
	got, err = resolve(t, d, q)
	if err != nil || got[0].Reason != ReasonITSMRequester {
		t.Fatalf("%+v %v", got, err)
	}
}

func Test_unestablished_plan_distrusts_the_manager(t *testing.T) {
	d := dir{ref("t"): fact("boss"), ref("requester"): fact("boss")}
	q := request(Item{Key: "k", Target: ref("t")})
	for _, ofRequester := range []bool{false, true} {
		q.OfRequester = ofRequester
		got, err := resolve(t, d, q)
		if err != nil || got[0].Reason != ReasonOwnPlan {
			t.Errorf("of requester %v: %+v %v", ofRequester, got, err)
		}
	}
}

func Test_barred_identity_never_approves(t *testing.T) {
	q := request(Item{Key: "k", Target: ref("t"), ManagerUntouched: true})
	q.ITSM, q.Barred = true, []Ref{ref("boss")}
	q.Fallback = []Account{human("boss"), human("fb")}
	got, err := resolve(t, dir{ref("t"): fact("boss")}, q)
	if err != nil || got[0].Reason != ReasonSelf || !slices.Equal(got[0].Approvers, []string{"fb"}) {
		t.Fatalf("%+v %v", got, err)
	}
}

// AC-53: the manager's own item stays uncovered for them, and a changed manager refuses.
func Test_manager_never_decides_own_item(t *testing.T) {
	items := []Item{{Key: "own", Target: ref("boss"), ManagerUntouched: true}, {Key: "other", Target: ref("t"), ManagerUntouched: true}}
	got, err := resolve(t, dir{ref("boss"): fact("boss"), ref("t"): fact("boss")}, request(items...))
	if err != nil {
		t.Fatal(err)
	}
	if err := Authorise(got, "boss", []string{"other"}); err != nil {
		t.Fatal(err)
	}
	for _, c := range [][]string{{"own"}, {"other", "own"}, {"unknown"}, nil} {
		if err := Authorise(got, "boss", c); !errors.Is(err, ErrNotAssigned) {
			t.Errorf("%v: %v", c, err)
		}
	}
}

func Test_assignee_changed(t *testing.T) {
	q := request(Item{Key: "k", Target: ref("t"), ManagerUntouched: true})
	was, err := resolve(t, dir{ref("t"): fact("boss")}, q)
	if err != nil {
		t.Fatal(err)
	}
	if err := Unchanged(was, was, []string{"k"}); err != nil {
		t.Fatal(err)
	}
	is, err := resolve(t, dir{}, q)
	if err != nil {
		t.Fatal(err)
	}
	if err := Unchanged(was, is, []string{"k"}); !errors.Is(err, ErrAssigneeChanged) {
		t.Fatalf("got %v", err)
	}
}
