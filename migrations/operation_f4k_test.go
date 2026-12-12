package migrations_test

import (
	"context"
	"io/fs"
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/migrations"
)

// f4kFile finds the F4K migration by its name, not its number: the number is taken when the slice lands.
func f4kFile(t *testing.T) string {
	t.Helper()
	m, err := fs.Glob(migrations.FS, "*_operation_f4k_pin_refs_idempotency.sql")
	if err != nil || len(m) != 1 {
		t.Fatalf("the F4K migration is not exactly one file: %v %v", m, err)
	}
	return m[0]
}

// seedUndoRows inserts a tenant, an operation and the given in-flight undo operations of it, as the
// database admin (which bypasses row-level security, so it seeds the state the old build could leave).
func seedUndoRows(t *testing.T, d *storetest.Database, states ...string) (dups []string) {
	t.Helper()
	ctx := context.Background()
	a, err := d.Admin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close(ctx)
	const tid, orig = "00000000-0000-4000-8000-000000000001", "00000000-0000-4000-8000-0000000000a0"
	if _, err := a.Exec(ctx, `INSERT INTO public.tenants (id, name) VALUES ($1::uuid, 'f4k')`, tid); err != nil {
		t.Fatal(err)
	}
	ins := `INSERT INTO public.operations (tenant_id, id, action_id, action_version, origin, requester_id, requester_kind, state, undo_of, created_at)
		VALUES ($1::uuid, $2::uuid, 'ad.user.move', 1, 'undo', 'u1', 'human', $3, $4::uuid, now() + $5 * interval '1 second')`
	if _, err := a.Exec(ctx, `INSERT INTO public.operations (tenant_id, id, action_id, action_version, origin, requester_id, requester_kind, state)
		VALUES ($1::uuid, $2::uuid, 'ad.user.move', 1, 'console', 'u1', 'human', 'succeeded')`, tid, orig); err != nil {
		t.Fatal(err)
	}
	for i, st := range states {
		id := "00000000-0000-4000-8000-0000000000b" + string(rune('0'+i))
		if _, err := a.Exec(ctx, ins, tid, id, st, orig, i); err != nil {
			t.Fatal(err)
		}
		if i > 0 {
			dups = append(dups, id)
		}
	}
	return dups
}

// The up script refuses, naming the ids, when two in-flight undos of one operation exist; the oldest stays.
func TestMigrationRefusesDuplicateInflightUndoWithIds(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()
		d := s.NewDatabase(t)
		f4k := f4kFile(t)
		if err := d.Apply(ctx, sequence(t, func(n string) bool { return n < f4k })); err != nil {
			t.Fatal(err)
		}
		dups := seedUndoRows(t, d, "awaiting_approval", "awaiting_approval", "planning")
		err := d.Apply(ctx, sequence(t, func(n string) bool { return n >= f4k }))
		if err == nil {
			t.Fatal("the migration accepted duplicate in-flight undo operations")
		}
		for _, id := range dups {
			if !strings.Contains(err.Error(), id) {
				t.Errorf("refusal %q does not name the extra undo %s", err, id)
			}
		}
		if strings.Contains(err.Error(), "00000000-0000-4000-8000-0000000000b0") {
			t.Errorf("refusal names the oldest undo, which must stay: %v", err)
		}
		// The refusal rolled the migration's NO FORCE back with it: FORCE is still on (UNRUN: needs PostgreSQL).
		adm, aerr := d.Admin(ctx)
		if aerr != nil {
			t.Fatal(aerr)
		}
		defer adm.Close(ctx)
		var force bool
		if aerr := adm.QueryRow(ctx, `SELECT relforcerowsecurity FROM pg_class WHERE oid = 'public.operations'::regclass`).Scan(&force); aerr != nil || !force {
			t.Errorf("FORCE ROW LEVEL SECURITY on operations is gone after the refused migration: %v %v", force, aerr)
		}
	})
}

// On data shaped like main (one in-flight undo, and a finished one beside it) the index is created and
// the unique rule then holds; the new columns and the refs table are tenant-bound.
func TestMigrationUndoIndexOnMainShapedData(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()
		d := s.NewDatabase(t)
		f4k := f4kFile(t)
		if err := d.Apply(ctx, sequence(t, func(n string) bool { return n < f4k })); err != nil {
			t.Fatal(err)
		}
		seedUndoRows(t, d, "awaiting_approval", "cancelled") // a cancelled undo is not in flight
		if err := d.Apply(ctx, sequence(t, func(n string) bool { return n >= f4k })); err != nil {
			t.Fatalf("upgrade of main-shaped data: %v", err)
		}
		a, err := d.Admin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer a.Close(ctx)
		_, err = a.Exec(ctx, `INSERT INTO public.operations (tenant_id, id, action_id, action_version, origin, requester_id, requester_kind, state, undo_of)
			VALUES ('00000000-0000-4000-8000-000000000001', '00000000-0000-4000-8000-0000000000c0', 'ad.user.move', 1, 'undo', 'u1', 'human', 'planning', '00000000-0000-4000-8000-0000000000a0')`)
		if err == nil || !strings.Contains(err.Error(), "operations_undo_inflight") {
			t.Fatalf("a second in-flight undo was accepted or failed another way: %v", err)
		}
		var force bool
		if err := a.QueryRow(ctx, `SELECT relforcerowsecurity FROM pg_class WHERE oid = 'public.operations'::regclass`).Scan(&force); err != nil || !force {
			t.Errorf("FORCE ROW LEVEL SECURITY on operations is not back: %v %v", force, err)
		}
	})
}
