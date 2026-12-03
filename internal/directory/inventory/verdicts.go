package inventory

import (
	"context"
	"fmt"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tablekind"
)

var _ = tablekind.Declare(tablekind.Table{Name: "public.tier0_verdicts", Entity: "DM-16", Kind: tablekind.Directory})

// MaxTier0Verdicts bounds one replaced set. A domain whose tier0 set is larger is refused whole: a truncated
// set would leave real tier0 objects with no chip, which reads as "not tier0".
const MaxTier0Verdicts = 500_000

const tier0VerdictChunk = 5_000

// Tier0Verdict is one object of the connector's tier0 set with its basis codes ("C1", "C2", ...).
type Tier0Verdict struct {
	Object GUID
	Bases  []string
}

// ReplaceTier0Verdicts stores the tier0 set the verification run vid computed for connection, taken at asOf
// (the start of the run), in place of the connection's previous set. It runs in the transaction that records
// the run, after the connection row is locked, so two runs never interleave. Call it only for a run that
// completed: an empty set from a completed run is valid and clears the rows; a failed run must not call it.
func (Writer) ReplaceTier0Verdicts(ctx context.Context, tx store.Tx, connection ConnectionID, vid string, asOf time.Time, set []Tier0Verdict) error {
	if !(Ref{connection, GUID(connection)}).Valid() || asOf.IsZero() {
		return ErrInvalid
	}
	if len(set) > MaxTier0Verdicts {
		return ErrTooMany
	}
	if err := requireTenant(ctx, tx); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM public.tier0_verdicts
		WHERE tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid AND connection_id = $1::uuid`, string(connection)); err != nil {
		return writeErr("clear tier0 verdicts", err)
	}
	for start := 0; start < len(set); start += tier0VerdictChunk {
		end := min(start+tier0VerdictChunk, len(set))
		objs, bases := make([]string, 0, end-start), make([]string, 0, end-start)
		for _, v := range set[start:end] {
			if !(Ref{connection, v.Object}).Valid() || len(v.Bases) == 0 {
				return ErrInvalid
			}
			joined := ""
			for i, b := range v.Bases {
				if b == "" || len(b) > 16 {
					return ErrInvalid
				}
				if i > 0 {
					joined += ","
				}
				joined += b
			}
			objs, bases = append(objs, string(v.Object)), append(bases, joined)
		}
		// The caller sends each object once; a repeat keeps the first entry.
		if _, err := tx.Exec(ctx, `INSERT INTO public.tier0_verdicts (tenant_id, connection_id, object_guid, bases, verification_id, as_of)
			SELECT NULLIF(current_setting('app.tenant_id', true), '')::uuid, $1::uuid, k.o, string_to_array(k.b, ','), $2::uuid, $3
			FROM unnest($4::uuid[], $5::text[]) AS k (o, b)
			ON CONFLICT (tenant_id, connection_id, object_guid) DO NOTHING`,
			string(connection), vid, asOf.UTC(), objs, bases); err != nil {
			return writeErr("store tier0 verdicts", fmt.Errorf("chunk: %w", err))
		}
	}
	return nil
}
