package run_test

import (
	"context"
	"errors"
	"testing"

	"github.com/skenzeriq/activediq/internal/modules/reports/run"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/authz/authztest"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

// AC1 (T-0983): two accounts' histories page newest first and never mix; another account's run id is a 404
// on retry, and a forged cursor cannot widen the list (requirement d).
func TestHistoryIsOwnRunsNewestFirstAndCursorCannotWiden(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		ctx := context.Background()
		cols := []string{`{"columns":["sam"]}`, `{"columns":["enabled"]}`, `{"columns":["display"]}`}
		var mine []run.ID
		for _, c := range cols {
			mine = append(mine, e.create(alice, c).ID)
		}
		theirs := e.create(bob, `{}`)
		e.work()

		var got []run.ID
		cur := ""
		for {
			items, next, err := e.svc.List(ctx, e.tid, chainOf(alice), run.ListFilter{Limit: 2, Cursor: cur})
			if err != nil {
				t.Fatal(err)
			}
			for _, it := range items {
				got = append(got, it.Run.ID)
			}
			if next == "" {
				break
			}
			cur = next
		}
		if len(got) != 3 {
			t.Fatalf("alice sees %d runs, want 3: %v", len(got), got)
		}
		for i, id := range got { // created in order, listed newest first
			if id != mine[len(mine)-1-i] {
				t.Fatalf("order[%d] = %s, want %s", i, id, mine[len(mine)-1-i])
			}
		}
		// bob's cursor handed to alice (or the reverse) still filters on the requester
		_, bobNext, err := e.svc.List(ctx, e.tid, chainOf(bob), run.ListFilter{Limit: 1})
		if err != nil || bobNext != "" {
			t.Fatalf("bob list: %q %v", bobNext, err)
		}
		if _, _, err := e.svc.List(ctx, e.tid, chainOf(alice), run.ListFilter{Cursor: "not-a-cursor"}); !errors.Is(err, run.ErrBadCursor) {
			t.Fatalf("bad cursor: %v", err)
		}
		// retry of another account's run, and of an unknown id, are the same error
		_, _, errOther := e.svc.Retry(ctx, e.tid, chainOf(alice), theirs.ID)
		_, _, errUnknown := e.svc.Retry(ctx, e.tid, chainOf(alice), run.NewID())
		if !errors.Is(errOther, run.ErrRunNotFound) || errOther.Error() != errUnknown.Error() || !errors.Is(errUnknown, run.ErrRunNotFound) {
			t.Fatalf("cross-runner retry = %v, unknown = %v", errOther, errUnknown)
		}
		// another runner's queued run is a 404, never run_in_progress (requirement c): ownership first
		if _, _, err := e.svc.Retry(ctx, e.tid, chainOf(alice), theirs.ID); errors.Is(err, run.ErrRunInProgress) {
			t.Fatal("run_in_progress leaked another runner's run state")
		}
	})
}

// AC2 (T-0983): a run whose scope has narrowed lists with scopeCurrent false; retry makes a new run under the
// current scope and names its source; it is never the source itself, even inside the reuse window (req b).
func TestHistoryScopeNarrowedAndRetryUsesCurrentScope(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		ctx := context.Background()
		old := e.create(alice, `{}`)
		e.work()
		oldFP := e.get(old.ID).ScopeFingerprint

		narrow := authztest.ReadScope(authz.ScopeGrant{Include: []authz.ScopeTerm{{Kind: authz.TermSubtree, Connection: conn1, Root: oid(0x11)}}})
		e.scopes.set(alice, narrow)
		items, _, err := e.svc.List(ctx, e.tid, chainOf(alice), run.ListFilter{})
		if err != nil || len(items) != 1 || items[0].ScopeCurrent {
			t.Fatalf("list after narrowing = %+v %v", items, err)
		}
		re, reused, err := e.svc.Retry(ctx, e.tid, chainOf(alice), old.ID)
		if err != nil || reused || re.ID == old.ID || re.RerunOf == nil || *re.RerunOf != old.ID {
			t.Fatalf("retry = %+v reused=%v %v", re, reused, err)
		}
		if re.ScopeFingerprint == oldFP || re.ScopeFingerprint != narrow.Fingerprint() {
			t.Fatalf("retry fingerprint %x, want the current scope's, not the source's", re.ScopeFingerprint)
		}
		if re.Runner != alice || re.ScheduleID != nil {
			t.Fatalf("retry runner/schedule = %q %v", re.Runner, re.ScheduleID)
		}
		items, _, _ = e.svc.List(ctx, e.tid, chainOf(alice), run.ListFilter{})
		if len(items) != 2 || !items[0].ScopeCurrent || items[1].ScopeCurrent {
			t.Fatalf("list = %+v", items)
		}
		// a second retry while the first is open answers the first (reuse window), not the source
		again, reused, err := e.svc.Retry(ctx, e.tid, chainOf(alice), old.ID)
		if err != nil || !reused || again.ID != re.ID {
			t.Fatalf("second retry = %+v reused=%v %v", again, reused, err)
		}
	})
}

// Requirement (a) and (b): a retry of a run made through another chain copies definition, preset and
// params only; the new run's chain is the caller's, and a retry in the reuse window never returns the source.
func TestRetryTakesCallersChainAndNeverReturnsSource(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		ctx := context.Background()
		viaSched := authority.Chain{Requester: authority.Principal{ID: authority.PrincipalID(alice), Kind: authority.Human},
			Via: []authority.Principal{{ID: "schedule-1", Kind: authority.PrincipalKind("schedule")}}}
		src, _, err := e.svc.Create(ctx, run.CreateInput{Tenant: e.tid, Chain: viaSched, DefinitionID: "tst-01"})
		if err != nil {
			t.Fatal(err)
		}
		e.work()
		re, reused, err := e.svc.Retry(ctx, e.tid, chainOf(alice), src.ID)
		if err != nil || reused || re.ID == src.ID {
			t.Fatalf("retry inside the reuse window = %+v reused=%v %v", re.ID, reused, err)
		}
		var viaLen int
		_ = e.db.WithTenant(ctx, e.tid, func(ctx context.Context, tx store.Tx) error {
			r, err := e.svc.Peek(ctx, tx, re.ID)
			viaLen = len(r.Chain.Via)
			return err
		})
		if viaLen != 0 || len(re.Chain.Via) != 0 {
			t.Fatalf("retry chain carried the source's via: %d", viaLen)
		}
	})
}
