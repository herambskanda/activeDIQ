package settings

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

type rec struct {
	calls []string
	cur   bool
	drain int
	fail  map[string]error
	ev    *Event
	admin bool
	step  error
}

func (r *rec) HasWorkflowAdmin(context.Context, Actor) (bool, error) {
	r.calls = append(r.calls, "authz")
	return r.admin, nil
}
func (r *rec) FreshSession(context.Context, Actor) error {
	r.calls = append(r.calls, "stepup")
	return r.step
}
func (r *rec) Begin(context.Context, tenant.ID) (Tx, error) {
	r.calls = append(r.calls, "begin")
	return r, r.fail["begin"]
}
func (r *rec) step1(n string) error { r.calls = append(r.calls, n); return r.fail[n] }
func (r *rec) LockSettings(context.Context) (bool, error) {
	return r.cur, r.step1("lock_for_update")
}
func (r *rec) ExpireOpenRequests(_ context.Context, reason string) (int, error) {
	return r.drain, r.step1("expire:" + reason)
}
func (r *rec) WriteEnabled(_ context.Context, e bool, _ Actor, n int) error {
	_ = e
	_ = n
	return r.step1("write")
}
func (r *rec) Audit(_ context.Context, e Event) error {
	r.ev = &e
	return r.step1("audit")
}
func (r *rec) Commit(context.Context) error   { return r.step1("commit") }
func (r *rec) Rollback(context.Context) error { r.calls = append(r.calls, "rollback"); return nil }

func TestSetWorkflowEnabled(t *testing.T) {
	boom := errors.New("boom")
	tests := []struct {
		name    string
		r       rec
		want    bool
		calls   []string
		res     Result
		wantErr error
	}{
		{"turn on", rec{admin: true, cur: false}, true,
			[]string{"authz", "stepup", "begin", "lock_for_update", "write", "audit", "commit"}, Result{Enabled: true, Changed: true}, nil},
		{"turn off drains before write", rec{admin: true, cur: true, drain: 4}, false,
			[]string{"authz", "stepup", "begin", "lock_for_update", "expire:feature_disabled", "write", "audit", "commit"},
			Result{Enabled: false, Changed: true, Drained: 4}, nil},
		{"unchanged on is a no-op: no write, no audit", rec{admin: true, cur: true}, true,
			[]string{"authz", "stepup", "begin", "lock_for_update", "rollback"}, Result{Enabled: true}, nil},
		{"unchanged off is a no-op: no drain", rec{admin: true, cur: false}, false,
			[]string{"authz", "stepup", "begin", "lock_for_update", "rollback"}, Result{}, nil},
		{"not admin stops before step-up", rec{admin: false}, true, []string{"authz"}, Result{}, ErrForbidden},
		{"stale step-up stops before any lock (on)", rec{admin: true, step: ErrStepUpRequired}, true,
			[]string{"authz", "stepup"}, Result{}, ErrStepUpRequired},
		{"stale step-up stops before any lock (off)", rec{admin: true, cur: true, step: ErrStepUpRequired}, false,
			[]string{"authz", "stepup"}, Result{}, ErrStepUpRequired},
		{"drain failure rolls back, no write", rec{admin: true, cur: true, fail: map[string]error{"expire:feature_disabled": boom}}, false,
			[]string{"authz", "stepup", "begin", "lock_for_update", "expire:feature_disabled", "rollback"}, Result{}, boom},
		{"write failure rolls back, no audit", rec{admin: true, cur: false, fail: map[string]error{"write": boom}}, true,
			[]string{"authz", "stepup", "begin", "lock_for_update", "write", "rollback"}, Result{}, boom},
		{"audit failure rolls back, no commit", rec{admin: true, cur: false, fail: map[string]error{"audit": boom}}, true,
			[]string{"authz", "stepup", "begin", "lock_for_update", "write", "audit", "rollback"}, Result{}, boom},
		{"commit failure reports an error", rec{admin: true, cur: false, fail: map[string]error{"commit": boom}}, true,
			[]string{"authz", "stepup", "begin", "lock_for_update", "write", "audit", "commit", "rollback"}, Result{}, boom},
		{"lock failure rolls back", rec{admin: true, fail: map[string]error{"lock_for_update": boom}}, true,
			[]string{"authz", "stepup", "begin", "lock_for_update", "rollback"}, Result{}, boom},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := tc.r
			res, err := SetWorkflowEnabled(context.Background(), Deps{Auth: &r, StepUp: &r, Store: &r}, Actor{Principal: "p"}, tc.want)
			if !errors.Is(err, tc.wantErr) || (tc.wantErr == nil && err != nil) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
			if !reflect.DeepEqual(r.calls, tc.calls) {
				t.Fatalf("calls = %v\nwant    %v", r.calls, tc.calls)
			}
			if res != tc.res {
				t.Fatalf("result = %+v, want %+v", res, tc.res)
			}
		})
	}
}

func TestAuditEventCarriesDirectionAndDrain(t *testing.T) {
	r := &rec{admin: true, cur: true, drain: 2}
	if _, err := SetWorkflowEnabled(context.Background(), Deps{Auth: r, StepUp: r, Store: r}, Actor{Principal: "p"}, false); err != nil {
		t.Fatal(err)
	}
	want := Event{Kind: "workflow.settings.changed", Actor: Actor{Principal: "p"}, From: true, To: false, Drained: 2}
	if r.ev == nil || *r.ev != want {
		t.Fatalf("event = %+v, want %+v", r.ev, want)
	}
}

func TestWrappedStepUpErrorKeepsType(t *testing.T) {
	r := &rec{admin: true, step: errors.Join(ErrStepUpRequired, errors.New("expired 10m ago"))}
	_, err := SetWorkflowEnabled(context.Background(), Deps{Auth: r, StepUp: r, Store: r}, Actor{}, true)
	if !errors.Is(err, ErrStepUpRequired) {
		t.Fatalf("err = %v", err)
	}
}
