package inventory_test

import (
	"context"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/platform/report"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

// T-1181: a connection with no PSO takes the fast plan (no group walk). It must resolve exactly as the
// full plan does: unread inputs and an untrusted closure are Unknown with a cause, never the domain
// policy. Each case runs once PSO-less and once with an unrelated PSO present (the full plan); both
// must agree.
func Test_pso_fast_path_matches_full_plan(t *testing.T) {
	cases := []struct {
		name       string
		dom        domPol
		dirty      bool
		src, cause string
	}{
		{"level unread", domPol{max: sec(42 * 86400), lock: sec(1800), psosRead: true, dflUnread: true}, false, "Unknown (policy not resolved)", "domain_level_not_read"},
		{"level low, PSOs unread", domPol{max: sec(42 * 86400), lock: sec(1800), dflLow: true}, false, "Domain policy", "none"},
		{"level ok, PSOs unread", domPol{max: sec(42 * 86400), lock: sec(1800)}, false, "Unknown (policy not resolved)", "pso_set_not_read"},
		{"dirty closure", domPol{max: sec(42 * 86400), lock: sec(1800), psosRead: true}, true, "Unknown (policy not resolved)", "group_closure_incomplete"},
		{"clean", domPol{max: sec(42 * 86400), lock: sec(1800), psosRead: true}, false, "Domain policy", "none"},
	}
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		for _, withPSO := range []bool{false, true} {
			for _, c := range cases {
				name := c.name
				if withPSO {
					name += " (PSO present)"
				}
				t.Run(name, func(t *testing.T) {
					{
						e := setup(t, s)
						reg := e.registry(t)
						e.hStructure(t, e.adA)
						now := hBase.Add(100 * 24 * time.Hour)
						w := world8{dom: c.dom,
							users:  []hUser{{guid: hGUID(1, 1), sam: "plain", rid: 1101, uac: i64(uacNormal), read: 15, pwdLastSet: now.Add(-20 * 24 * time.Hour)}},
							groups: []grpM{{guid: hGUID(2, 1), name: "G", rid: 2001, members: []string{hGUID(1, 1)}}}}
						if withPSO {
							w.psos = []psoM{{guid: hGUID(3, 1), name: "Elsewhere", prec: i64(1), max: sec(86400), lock: sec(60), stored: true, applies: []string{hGUID(2, 9)}}}
						}
						e.seed8(t, e.adA, w, now.Add(-time.Hour))
						if c.dirty {
							if err := e.tx(t, e.a, func(ctx context.Context, tx store.Tx) error {
								_, err := tx.Exec(ctx, `INSERT INTO public.inventory_group_closure_dirty (tenant_id, connection_id, group_guid)
								VALUES (NULLIF(current_setting('app.tenant_id', true), '')::uuid, $1::uuid, $2::uuid)`, string(e.adA), hGUID(2, 1))
								return err
							}); err != nil {
								t.Fatal(err)
							}
						}
						res := e.run(t, reg, hQuery{dataset: inventory.DatasetUsers, cols: []report.ColumnID{"sam_account_name", "policy_source", "password_state_reason"},
							scope: e.scopeNC(e.adA), now: now})
						if len(res.rows) != 1 {
							t.Fatalf("%d rows", len(res.rows))
						}
						var r map[report.ColumnID]report.Cell
						for _, x := range res.rows {
							r = x
						}
						if got := string(r["policy_source"].DigestValue()); got != c.src {
							t.Errorf("policy_source %q, want %q", got, c.src)
						}
						if got := string(r["password_state_reason"].DigestValue()); got != c.cause {
							t.Errorf("reason %q, want %q", got, c.cause)
						}
					}
				})
			}
		}
	})
}
