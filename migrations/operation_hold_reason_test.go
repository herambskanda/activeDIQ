package migrations_test

import (
	"context"
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/migrations"
)

// An itsm_origin hold is accepted by operations_hold_reason_check; an unknown reason is still refused.
func TestOperationHoldReasonAcceptsItsmOriginRefusesUnknown(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()
		d := s.NewDatabase(t)
		if err := d.Apply(ctx, migrations.FS); err != nil {
			t.Fatal(err)
		}
		a, err := d.Admin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer a.Close(ctx)
		const tid = "00000000-0000-4000-8000-000000000001"
		if _, err := a.Exec(ctx, `INSERT INTO public.tenants (id, name) VALUES ($1::uuid, 'hold')`, tid); err != nil {
			t.Fatal(err)
		}
		ins := `INSERT INTO public.operations (tenant_id, id, action_id, action_version, origin, requester_id, requester_kind, state, hold_reason)
			VALUES ($1::uuid, $2::uuid, 'ad.user.move', 1, 'itsm', 'u1', 'human', 'awaiting_approval', $3)`
		if _, err := a.Exec(ctx, ins, tid, "00000000-0000-4000-8000-0000000000d0", "itsm_origin"); err != nil {
			t.Fatalf("an itsm_origin hold was refused: %v", err)
		}
		_, err = a.Exec(ctx, ins, tid, "00000000-0000-4000-8000-0000000000d1", "not_a_reason")
		if err == nil || !strings.Contains(err.Error(), "operations_hold_reason_check") {
			t.Fatalf("an unknown hold reason was accepted or failed another way: %v", err)
		}
	})
}
