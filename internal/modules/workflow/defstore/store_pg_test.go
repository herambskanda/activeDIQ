package defstore

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/skenzeriq/activediq/internal/modules/workflow/definitions"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	dbstore "github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
	"github.com/skenzeriq/activediq/internal/platform/tenant/tenanttest"
)

func TestMain(m *testing.M) { os.Exit(storetest.Main(m)) }

type anyone struct{}

func (anyone) KnownAction(context.Context, string) (bool, error) { return true, nil }
func (anyone) Scope(_ context.Context, s definitions.Scope) (definitions.Scope, bool, error) {
	return s, true, nil
}
func (anyone) Role(_ context.Context, id string) (string, bool, error)  { return id, true, nil }
func (anyone) Group(_ context.Context, id string) (string, bool, error) { return id, true, nil }
func (anyone) Resolve(context.Context, definitions.Assignee) ([]definitions.Account, error) {
	return []definitions.Account{{ID: "a", Kind: authority.Human}}, nil
}
func (anyone) MayApprove(context.Context, string, definitions.AppliesTo) (bool, error) {
	return true, nil
}
func (anyone) ManagersWithoutAccount(context.Context, definitions.AppliesTo) (int, []string, error) {
	return 0, nil, nil
}

func body(t *testing.T, order int, name string) []byte {
	t.Helper()
	d := definitions.ManagerApproves(order, []string{"ad.group.addMember"},
		[]definitions.Assignee{{Kind: definitions.AssigneeRole, ID: "approvers"}})
	d.Name = name
	d.Stages[0].Assignees = []definitions.Assignee{{Kind: definitions.AssigneeRole, ID: "approvers"}}
	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func review(ctx context.Context, tx dbstore.Tx, tid, id string) (definitions.Validated, error) {
	d, err := GetDraft(ctx, tx, tid, id)
	if err != nil {
		return definitions.Validated{}, err
	}
	v, _, err := definitions.Validate(ctx, d, nil, anyone{})
	return v, err
}

// AC-36 at the store: a pinned version keeps its content when v2 is published and v1 archived; also
// the stale-review, order-clash, immutability and tenancy guards.
func Test_writes_need_a_live_step(t *testing.T) {
	var zero step.Step
	ctx := context.Background()
	_, pubErr := Publish(ctx, zero, "t", definitions.Validated{}, "u")
	for _, err := range []error{
		CreateDraft(ctx, zero, "t", "d", nil, "u"), UpdateDraft(ctx, zero, "t", "d", 1, nil, "u"),
		pubErr, Archive(ctx, zero, "t", "d", "u"), DeleteDraft(ctx, zero, "t", "d", 1),
	} {
		if !errors.Is(err, step.ErrZeroStep) {
			t.Errorf("got %v", err)
		}
	}
}

func Test_definition_pinning_open_requests(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		d := s.NewMigratedDatabase(t)
		a, b := tenanttest.Seed(t, d.ExecOwner, "A"), tenanttest.Seed(t, d.ExecOwner, "B")
		db, err := dbstore.Open(context.Background(), dbstore.Config{DSN: d.AppDSN()})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(db.Close)
		in := func(tid tenant.ID, f func(ctx context.Context, tx dbstore.Tx) error) error {
			return db.WithTenant(context.Background(), tid, f)
		}
		tid, id, other := a.String(), tenanttest.NewID(t).String(), tenanttest.NewID(t).String()
		publishNext := func(id string) (int, error) {
			var n int
			err := in(a, func(ctx context.Context, tx dbstore.Tx) error {
				v, err := review(ctx, tx, tid, id)
				if err != nil {
					return err
				}
				n, err = publish(ctx, tx, tid, v, "admin")
				return err
			})
			return n, err
		}
		draft := func(id string, order int, name string) {
			t.Helper()
			if err := in(a, func(ctx context.Context, tx dbstore.Tx) error {
				return createDraft(ctx, tx, tid, id, body(t, order, name), "admin")
			}); err != nil {
				t.Fatal(err)
			}
		}

		draft(id, 10, "one")
		if n, err := publishNext(id); err != nil || n != 1 {
			t.Fatalf("v1: %d %v", n, err)
		}
		draft(id, 10, "two")

		// A draft edited after its review is not published.
		err = in(a, func(ctx context.Context, tx dbstore.Tx) error {
			v, err := review(ctx, tx, tid, id)
			if err != nil {
				return err
			}
			if err := updateDraft(ctx, tx, tid, id, v.Revision(), body(t, 10, "edited"), "admin"); err != nil {
				return err
			}
			_, err = publish(ctx, tx, tid, v, "admin")
			return err
		})
		if !errors.Is(err, ErrStale) {
			t.Fatalf("stale review: %v", err)
		}
		// A step that swallows the refusal and commits still leaves v1 published.
		if err := in(a, func(ctx context.Context, tx dbstore.Tx) error {
			v, err := review(ctx, tx, tid, id)
			if err != nil {
				return err
			}
			if err := updateDraft(ctx, tx, tid, id, v.Revision(), body(t, 10, "two"), "admin"); err != nil {
				return err
			}
			if _, err := publish(ctx, tx, tid, v, "admin"); !errors.Is(err, ErrStale) {
				t.Errorf("swallowed stale: %v", err)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if err := in(a, func(ctx context.Context, tx dbstore.Tx) error {
			live, err := ListPublished(ctx, tx, tid)
			if len(live) != 1 || live[0].Version != 1 {
				t.Errorf("live after swallowed stale: %+v", live)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if n, err := publishNext(id); err != nil || n != 2 {
			t.Fatalf("v2: %d %v", n, err)
		}
		draft(other, 10, "clash")
		if _, err := publishNext(other); !errors.Is(err, ErrOrderClash) {
			t.Fatalf("order clash: %v", err)
		}

		if err := in(a, func(ctx context.Context, tx dbstore.Tx) error {
			v1, err := Pinned(ctx, tx, tid, id, 1)
			if err != nil {
				return err
			}
			live, err := ListPublished(ctx, tx, tid)
			if err != nil {
				return err
			}
			if v1.Name != "one" || !v1.ReleasesHolds || !live[0].ReleasesHolds || len(live) != 1 || live[0].Version != 2 || live[0].Name != "two" {
				t.Errorf("pinned %q, live %+v", v1.Name, live)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		for name, sql := range map[string]string{
			"edit a published body":  `UPDATE public.workflow_definitions SET body = '{}'::jsonb WHERE state = 'published'`,
			"edit an archived name":  `UPDATE public.workflow_definitions SET name = 'x' WHERE state = 'archived'`,
			"revive an archived one": `UPDATE public.workflow_definitions SET state = 'published', archived_at = NULL WHERE state = 'archived'`,
			"delete":                 `DELETE FROM public.workflow_definitions`,
		} {
			if err := in(a, func(ctx context.Context, tx dbstore.Tx) error {
				_, err := tx.Exec(ctx, sql)
				return err
			}); err == nil {
				t.Errorf("%s was allowed", name)
			}
		}

		if err := in(b, func(ctx context.Context, tx dbstore.Tx) error {
			// The tenant parameter names A; row-level security still shows B nothing.
			if _, err := Pinned(ctx, tx, tid, id, 1); !errors.Is(err, ErrNotFound) {
				t.Errorf("second tenant read: %v", err)
			}
			return archive(ctx, tx, tid, id, "admin")
		}); !errors.Is(err, ErrNotFound) {
			t.Errorf("second tenant archive: %v", err)
		}
	})
}

// A draft can be deleted at its revision; a published version cannot.
func Test_delete_draft_keeps_versions(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		d := s.NewMigratedDatabase(t)
		tid := tenanttest.Seed(t, d.ExecOwner, "A")
		const id = "7b2f9c10-5d4e-4a8b-9c31-2e6f8a0b1d24"
		db, err := dbstore.Open(context.Background(), dbstore.Config{DSN: d.AppDSN()})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(db.Close)
		if err := db.WithTenant(context.Background(), tid, func(ctx context.Context, tx dbstore.Tx) error {
			tenantID := tid.String()
			if err := createDraft(ctx, tx, tenantID, id, body(t, 10, "one"), "admin"); err != nil {
				return err
			}
			v, err := review(ctx, tx, tenantID, id)
			if err != nil {
				return err
			}
			if _, err := publish(ctx, tx, tenantID, v, "admin"); err != nil {
				return err
			}
			if err := createDraft(ctx, tx, tenantID, id, body(t, 10, "two"), "admin"); err != nil {
				return err
			}
			draft, err := GetDraft(ctx, tx, tenantID, id)
			if err != nil {
				return err
			}
			if draft.Revision <= v.Revision() {
				t.Errorf("revision %d reuses %d", draft.Revision, v.Revision())
			}
			if err := deleteDraft(ctx, tx, tenantID, id, draft.Revision+1); !errors.Is(err, ErrStale) {
				t.Errorf("stale delete: %v", err)
			}
			if err := deleteDraft(ctx, tx, tenantID, id, draft.Revision); err != nil {
				return err
			}
			got, err := Get(ctx, tx, tenantID, id)
			if err != nil {
				return err
			}
			if got.Draft != nil || got.Published == nil || got.Published.Version != 1 {
				t.Errorf("after delete: %+v", got)
			}
			// A recreated draft never takes a deleted draft's revision, also with no version left to
			// count from: a stale If-Match must not reach another admin's draft.
			const fresh = "7b2f9c10-5d4e-4a8b-9c31-2e6f8a0b1d25"
			if err := createDraft(ctx, tx, tenantID, fresh, body(t, 20, "mine"), "admin"); err != nil {
				return err
			}
			old, err := GetDraft(ctx, tx, tenantID, fresh)
			if err != nil {
				return err
			}
			if err := deleteDraft(ctx, tx, tenantID, fresh, old.Revision); err != nil {
				return err
			}
			if err := createDraft(ctx, tx, tenantID, fresh, body(t, 20, "theirs"), "other"); err != nil {
				return err
			}
			if err := updateDraft(ctx, tx, tenantID, fresh, old.Revision, body(t, 20, "clobbered"), "admin"); !errors.Is(err, ErrStale) {
				t.Errorf("stale update of a recreated draft: %v", err)
			}
			if err := deleteDraft(ctx, tx, tenantID, fresh, old.Revision); !errors.Is(err, ErrStale) {
				t.Errorf("stale delete of a recreated draft: %v", err)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	})
}
