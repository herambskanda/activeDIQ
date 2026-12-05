package run

import (
	"context"
	jsonv2 "encoding/json/v2"
	"errors"

	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// ErrRowNotFound is a rowKey that is not a row of the run, or a run that is not a change-history report: 404.
var ErrRowNotFound = errors.New("run: no such row")

// MemberName is one in-scope member of a membership change, as frozen with the run.
type MemberName struct {
	GUID string
	Name string
}

// RowDetailQuery is one detail read. Side is "add" or "remove" and selects the page of member names.
type RowDetailQuery struct {
	RowKey string // canonical lower-case change id
	Side   string
	Limit  int // 0: DefaultPageSize
	Cursor string
}

// RowDetail is the frozen detail of one row and one page of its member names.
type RowDetail struct {
	Run    Run
	Detail FrozenDetail
	Names  []MemberName
	Next   string // "" on the last page
}

const rowDetailSQL = `SELECT detail::text FROM public.report_run_rows WHERE run_id = $1::uuid AND row_key = $2 AND detail IS NOT NULL`

// The names are ordered by name (byte order) then GUID, so a page is stable; the cursor is an offset into
// that order of one side of one row of one run.
const memberNamesSQL = `SELECT name, member_guid::text FROM public.report_run_row_members
WHERE run_id = $1::uuid AND row_key = $2 AND side = $3 ORDER BY name COLLATE "C", member_guid LIMIT $4 OFFSET $5`

// RowDetail reads the frozen detail of one row of a change-history run, after the full read gate (§6.6,
// checks 2 to 5, the gate of Page). Nothing is read from a dataset: everything is what the run stored.
func (s *Service) RowDetail(ctx context.Context, tid tenant.ID, chain authority.Chain, id ID, q RowDetailQuery) (RowDetail, error) {
	limit := q.Limit
	if limit == 0 {
		limit = DefaultPageSize
	}
	if limit < 1 || limit > MaxPageSize {
		return RowDetail{}, ErrBadLimit
	}
	if q.Side != "add" && q.Side != "remove" {
		return RowDetail{}, ErrBadCursor
	}
	bound := q.RowKey + ":" + q.Side
	var off int64
	if q.Cursor != "" {
		c, err := decodeCursor(q.Cursor)
		if err != nil || c.Run != id.String() || c.Sort != bound {
			return RowDetail{}, ErrBadCursor // a cursor belongs to one run, one row and one side
		}
		off = c.Off
	}
	var out RowDetail
	err := s.Read(ctx, tid, OpRowDetail, id, chain, ForPage, func(ctx context.Context, tx store.Tx, r Run) error {
		out.Run = r
		def, ok := s.Catalog.Definition(r.DefinitionID, r.DefinitionVer)
		if !ok {
			return ErrDefinitionUnknown
		}
		if def.Dataset.ID != ChangeDataset {
			return ErrRowNotFound
		}
		var dj string
		if err := tx.QueryRow(ctx, rowDetailSQL, id.String(), q.RowKey).Scan(&dj); err != nil {
			if store.IsNoRows(err) {
				return ErrRowNotFound
			}
			return err
		}
		if err := jsonv2.Unmarshal([]byte(dj), &out.Detail); err != nil || out.Detail.V != 1 {
			return errors.New("run: a stored row detail could not be read")
		}
		total := out.Detail.Added
		if q.Side == "remove" {
			total = out.Detail.Removed
		}
		if total == 0 || off >= total {
			return nil
		}
		rows, err := tx.Query(ctx, memberNamesSQL, id.String(), q.RowKey, q.Side, limit+1, off)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var m MemberName
			if err := rows.Scan(&m.Name, &m.GUID); err != nil {
				return err
			}
			out.Names = append(out.Names, m)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if len(out.Names) > limit {
			out.Names = out.Names[:limit]
			out.Next = cursor{V: 1, Run: id.String(), Sort: bound, Off: off + int64(limit)}.encode()
		}
		return nil
	})
	return out, err
}
