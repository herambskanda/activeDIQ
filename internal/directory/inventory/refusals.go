package inventory

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"regexp"
	"sort"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tablekind"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

var _ = tablekind.Declare(tablekind.Table{Name: "public.nc_sync_refusals", Entity: "DM-14", Kind: tablekind.Directory})

// MaxRefusedFindingEntries bounds the entries one naming context's finding holds (T-1250's cap on
// DomainReport.RefusedEntries); the rest are only counted, in Omitted.
const MaxRefusedFindingEntries = 1000

var (
	// refusalAttrRE and refusalCodeRE are the closed spellings of RefusedEntry.Attr and .Code: the sync
	// package's own attribute names and its fixed refusal vocabulary. A value that does not match is
	// refused before it is stored, so a directory value can never reach the finding by this route.
	refusalAttrRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]{0,63}$`)
	refusalCodeRE = regexp.MustCompile(`^[a-z][a-z_]{0,31}$`)
)

// RefusedEntry is one entry a pass refused as malformed: who and why, never what. Object is the entry's
// objectGUID, empty when the GUID itself was the malformed part.
type RefusedEntry struct {
	Object GUID   `json:"object"`
	Attr   string `json:"attr"`
	Code   string `json:"code"`
}

// PassRefusals is what one naming context's completed pass refused: Count in all, Entries up to
// MaxRefusedFindingEntries of them and Omitted the rest (Count = len(Entries) + Omitted).
type PassRefusals struct {
	NC      GUID
	Count   int
	Omitted int
	Entries []RefusedEntry
}

func (p PassRefusals) valid() bool {
	if n, ok := canon(string(p.NC)); !ok || n != string(p.NC) {
		return false
	}
	if p.Count < 0 || p.Omitted < 0 || len(p.Entries) > MaxRefusedFindingEntries || p.Count != len(p.Entries)+p.Omitted {
		return false
	}
	for _, e := range p.Entries {
		if e.Object != "" {
			if o, ok := canon(string(e.Object)); !ok || o != string(e.Object) {
				return false
			}
		}
		if !refusalAttrRE.MatchString(e.Attr) || !refusalCodeRE.MatchString(e.Code) {
			return false
		}
	}
	return true
}

// RecordRefusals replaces the naming context's refusal finding with the one of the pass that just
// completed (as of asOf), in the caller's tenant transaction next to RecordPass. A pass with nothing
// refused clears the finding. An older pass than the one stored changes nothing.
func (Writer) RecordRefusals(ctx context.Context, tx store.Tx, connection ConnectionID, p PassRefusals, asOf time.Time) error {
	if err := validPassRef(connection, p.NC); err != nil || !p.valid() || asOf.IsZero() {
		return ErrInvalid
	}
	if err := requireTenant(ctx, tx); err != nil {
		return err
	}
	entries := p.Entries
	if entries == nil {
		entries = []RefusedEntry{}
	}
	raw, err := json.Marshal(entries)
	if err != nil {
		return ErrInvalid
	}
	if _, err := tx.Exec(ctx, `INSERT INTO public.nc_sync_refusals AS f (tenant_id, connection_id, nc_guid, pass_at, refused_count, omitted, entries)
		VALUES (NULLIF(current_setting('app.tenant_id', true), '')::uuid, $1::uuid, $2::uuid, $3, $4, $5, $6::jsonb)
		ON CONFLICT (tenant_id, connection_id, nc_guid) DO UPDATE
		SET pass_at = EXCLUDED.pass_at, refused_count = EXCLUDED.refused_count, omitted = EXCLUDED.omitted, entries = EXCLUDED.entries
		WHERE f.pass_at <= EXCLUDED.pass_at`,
		string(connection), string(p.NC), asOf.UTC(), p.Count, p.Omitted, string(raw)); err != nil {
		return writeErr("record refusals", err)
	}
	return nil
}

// RefusalFinding is the sync health finding of one naming context: its newest completed pass refused
// entries as malformed. It carries identifiers and fixed codes only.
type RefusalFinding struct {
	Connection ConnectionID
	NC         GUID
	PassAt     time.Time
	Count      int
	Omitted    int
	Entries    []RefusedEntry
}

// RefusalFindings returns the findings of the covered connections: one per naming context whose newest
// pass refused something, ordered by connection then NC. A naming context with a clean newest pass has
// none. Read in one tenant transaction, like Freshness.
func (r *Reader) RefusalFindings(ctx context.Context, tid tenant.ID, connections []ConnectionID) ([]RefusalFinding, error) {
	if len(connections) == 0 {
		return nil, ErrInvalid
	}
	if len(connections) > MaxFreshnessConnections {
		return nil, ErrTooMany
	}
	ids := make([]string, 0, len(connections))
	seen := map[ConnectionID]bool{}
	for _, c := range connections {
		if s, ok := canon(string(c)); !ok || s != string(c) {
			return nil, ErrInvalid
		}
		if !seen[c] {
			seen[c] = true
			ids = append(ids, string(c))
		}
	}
	sort.Strings(ids)
	var out []RefusalFinding
	err := r.with(ctx, tid, func(ctx context.Context, tx store.Tx) error {
		rows, err := tx.Query(ctx, `SELECT connection_id::text, nc_guid::text, pass_at, refused_count, omitted, entries
			FROM public.nc_sync_refusals
			WHERE tenant_id = $1::uuid AND connection_id = ANY($2::uuid[]) AND refused_count > 0
			ORDER BY connection_id, nc_guid`, tid.String(), ids)
		if err != nil {
			return fmt.Errorf("inventory: refusal findings: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var f RefusalFinding
			var conn, nc string
			var raw []byte
			if err := rows.Scan(&conn, &nc, &f.PassAt, &f.Count, &f.Omitted, &raw); err != nil {
				return fmt.Errorf("inventory: refusal findings: %w", err)
			}
			f.Connection, f.NC = ConnectionID(conn), GUID(nc)
			if err := json.Unmarshal(raw, &f.Entries); err != nil {
				return ErrCorrupt
			}
			out = append(out, f)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
