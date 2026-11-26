package inventory_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

// T-1239: the guards of ReplaceTier0Verdicts. A refused set must leave the previous rows (the caller's
// transaction rolls back), and a repeated object keeps its first entry.
func Test_ReplaceTier0Verdicts_guards(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		asOf := time.Date(2026, 11, 4, 9, 0, 0, 0, time.UTC)
		vid := hGUID(0x9a, 1)
		obj := func(i int) inventory.GUID { return inventory.GUID(hGUID(0x7a, i)) }
		ok := []inventory.Tier0Verdict{{Object: obj(1), Bases: []string{"C1"}}}
		replace := func(at time.Time, set []inventory.Tier0Verdict) error {
			return e.tx(t, e.a, func(ctx context.Context, tx store.Tx) error {
				return inventory.Writer{}.ReplaceTier0Verdicts(ctx, tx, e.adA, vid, at, set)
			})
		}
		stored := func() map[string][]string {
			got := map[string][]string{}
			err := e.tx(t, e.a, func(ctx context.Context, tx store.Tx) error {
				rows, err := tx.Query(ctx, `SELECT object_guid::text, bases FROM public.tier0_verdicts WHERE connection_id = $1::uuid`, string(e.adA))
				if err != nil {
					return err
				}
				defer rows.Close()
				for rows.Next() {
					var g string
					var b []string
					if err := rows.Scan(&g, &b); err != nil {
						return err
					}
					got[g] = b
				}
				return rows.Err()
			})
			if err != nil {
				t.Fatal(err)
			}
			return got
		}
		if err := replace(asOf, ok); err != nil {
			t.Fatal(err)
		}

		bad := []struct {
			name string
			at   time.Time
			set  []inventory.Tier0Verdict
			want error
		}{
			{"zero as-of", time.Time{}, ok, inventory.ErrInvalid},
			{"empty bases", asOf, []inventory.Tier0Verdict{{Object: obj(2)}}, inventory.ErrInvalid},
			{"empty basis code", asOf, []inventory.Tier0Verdict{{Object: obj(2), Bases: []string{""}}}, inventory.ErrInvalid},
			{"over-long basis", asOf, []inventory.Tier0Verdict{{Object: obj(2), Bases: []string{strings.Repeat("C", 17)}}}, inventory.ErrInvalid},
			{"zero object", asOf, []inventory.Tier0Verdict{{Bases: []string{"C1"}}}, inventory.ErrInvalid},
			{"over the cap", asOf, make([]inventory.Tier0Verdict, inventory.MaxTier0Verdicts+1), inventory.ErrTooMany},
		}
		for _, c := range bad {
			if err := replace(c.at, c.set); !errors.Is(err, c.want) {
				t.Errorf("%s: err = %v, want %v", c.name, err, c.want)
			}
			if got := stored(); len(got) != 1 || !slices.Equal(got[string(obj(1))], []string{"C1"}) {
				t.Errorf("%s: previous set not kept: %v", c.name, got)
			}
		}

		// A repeated object keeps its first entry.
		dup := []inventory.Tier0Verdict{{Object: obj(3), Bases: []string{"C2"}}, {Object: obj(3), Bases: []string{"C9"}}}
		if err := replace(asOf, dup); err != nil {
			t.Fatal(err)
		}
		if got := stored(); len(got) != 1 || !slices.Equal(got[string(obj(3))], []string{"C2"}) {
			t.Errorf("duplicate: got %v, want first entry C2 only", got)
		}
	})
}
