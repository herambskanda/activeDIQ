package run

import (
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"slices"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/report"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/reportsql"
)

// The datasets behind the change-history row detail (reports.md §3.3b). A run of ChangeDataset freezes, with
// each row, what the docked detail shows beyond the row's cells; the in-scope members of a membership change
// come from MemberDataset, read once while the run is running, under the run's scope.
const (
	ChangeDataset report.DatasetID = "inventory.object_changes"
	MemberDataset report.DatasetID = "inventory.object_change_members"
)

// DatasetCatalog is the optional second face of a Catalog: the registered forms of a dataset by ID. The
// run job needs it only to freeze the member references of a change-history run.
type DatasetCatalog interface {
	DatasetOf(id report.DatasetID) (report.Dataset, reportsql.Dataset, bool)
}

// FrozenDetail is what report_run_rows.detail holds for a change-history row (version 1). It carries
// names and times only: no old or new value, no secret, no security descriptor (spec rule 3).
type FrozenDetail struct {
	V          int       `json:"v"`
	ObjectGUID string    `json:"object_guid"`
	ObjectKind string    `json:"object_kind"`
	Change     string    `json:"change"` // change_kind: created, edited, moved, renamed, deleted, credential, permissions, unknown
	Name       string    `json:"name"`
	Logon      string    `json:"logon,omitempty"`
	DN         string    `json:"dn"`
	ObservedAt time.Time `json:"observed_at"`
	Attributes []string  `json:"attributes"`
	Operation  string    `json:"operation,omitempty"` // set only when activeDIQ made the change
	Principal  string    `json:"principal,omitempty"`
	Added      int64     `json:"added"` // in scope
	Removed    int64     `json:"removed"`
	AddedOut   int64     `json:"added_out"` // outside the run's scope: counted, never named
	RemovedOut int64     `json:"removed_out"`
}

// detailColumns are the dataset columns the freeze reads, in addition to the run's own.
var detailColumns = []report.ColumnID{"object_guid", "object_kind", "change_kind", "name", "sam_account_name", "dn",
	"attributes_changed", "observed_at", "operation_id", "operation_principal",
	"members_added", "members_removed", "members_added_out_of_scope", "members_removed_out_of_scope"}

// freezer builds the frozen detail of each row of a change-history run as the rows stream past.
type freezer struct {
	idx     map[report.ColumnID]int
	members []string // keys of the rows that have in-scope members to freeze
}

// newFreezer extends q with the detail columns the run does not list itself, which the run then reads
// and drops before storing the cells (the stored columns, the digest and the export are unchanged).
func newFreezer(def Definition, q report.Query) (*freezer, report.Query, error) {
	if def.Dataset.ID != ChangeDataset || len(q.Hidden) > 0 || q.Group != nil {
		return nil, q, nil
	}
	sq := q
	sq.Columns = slices.Clone(q.Columns)
	f := &freezer{idx: map[report.ColumnID]int{}}
	for _, id := range detailColumns {
		if _, ok := def.Dataset.Column(id); !ok {
			return nil, q, &runFailure{reason: FailInternal}
		}
		i := slices.Index(sq.Columns, id)
		if i < 0 {
			sq.Columns = append(sq.Columns, id)
			i = len(sq.Columns) - 1
		}
		f.idx[id] = i
	}
	return f, sq, nil
}

// detail renders the frozen detail of one row and notes it when it has members to freeze.
func (f *freezer) detail(row report.Row) (string, error) {
	cell := func(id report.ColumnID) report.Cell { return row.Cells[f.idx[id]] }
	d := FrozenDetail{V: 1, ObjectKind: cell("object_kind").Text(), Change: cell("change_kind").Text(),
		Name: cell("name").Text(), Logon: cell("sam_account_name").Text(), DN: cell("dn").Text(),
		ObservedAt: cell("observed_at").Time(), Attributes: cell("attributes_changed").List(),
		Added: cell("members_added").Int(), Removed: cell("members_removed").Int(),
		AddedOut: cell("members_added_out_of_scope").Int(), RemovedOut: cell("members_removed_out_of_scope").Int()}
	if g := cell("object_guid").GUID(); !g.IsZero() {
		d.ObjectGUID = report.GUIDString(g)
	}
	if d.ObjectGUID == "" || d.Change == "" || d.ObservedAt.IsZero() {
		return "", errors.New("run: a change row lacks its identity")
	}
	if op := cell("operation_id").GUID(); !op.IsZero() {
		d.Operation, d.Principal = report.GUIDString(op), cell("operation_principal").Text()
		if d.Principal == "" {
			return "", errors.New("run: a change by activeDIQ lacks its principal")
		}
	}
	if d.Attributes == nil {
		d.Attributes = []string{}
	}
	if d.Added+d.Removed > 0 {
		f.members = append(f.members, row.Key)
	}
	b, err := jsonv2.Marshal(d)
	return string(b), err
}

const insertRowsDetail = `INSERT INTO public.report_run_rows (tenant_id, run_id, row_key, ordinal, cells, sort_keys, detail)
SELECT NULLIF(current_setting('app.tenant_id', true), '')::uuid, $1::uuid, u.row_key, u.ordinal, u.cells::jsonb, u.sort_keys::jsonb, u.detail::jsonb
FROM unnest($2::text[], $3::bigint[], $4::text[], $5::text[], $6::text[]) AS u(row_key, ordinal, cells, sort_keys, detail)`

const insertMembers = `INSERT INTO public.report_run_row_members (tenant_id, run_id, row_key, side, name, member_guid)
SELECT NULLIF(current_setting('app.tenant_id', true), '')::uuid, $1::uuid, u.row_key, u.side, u.name, u.guid
FROM unnest($2::text[], $3::text[], $4::text[], $5::uuid[]) AS u(row_key, side, name, guid)
ON CONFLICT DO NOTHING`

// memberBatch is how many changes one member query names (the preset's subjects limit).
const memberBatch = 100

// memberDefinition is the in-code definition the member read resolves against: the members of the changes
// named as subjects, by the change_id column, under the run's scope like every other read.
func memberDefinition() report.Definition {
	return report.Definition{ID: "change-members", Version: 1, Category: report.CategoryGroups, Title: "Members of changes",
		Dataset: MemberDataset, Columns: []report.ColumnID{"change_id", "member_guid", "action", "member_name"},
		Presets: []report.Preset{{ID: "members", Requires: &report.Subjects{Min: 1, Max: memberBatch, Column: "change_id", Kind: "group"}}}}
}

// freezeMembers stores the in-scope members of every membership change noted, by member GUID with the name as
// last observed. A member outside the scope is not in the read, so it is never stored: it stays a count.
func (s *Service) freezeMembers(ctx context.Context, t store.Tx, r Run, f *freezer, scope authz.ReadScope, now time.Time) error {
	if f == nil || len(f.members) == 0 {
		return nil
	}
	dc, ok := s.Catalog.(DatasetCatalog)
	if !ok {
		return &runFailure{reason: FailInternal}
	}
	ds, sqlDS, ok := dc.DatasetOf(MemberDataset)
	if !ok {
		return &runFailure{reason: FailInternal}
	}
	def := memberDefinition()
	for chunk := range slices.Chunk(f.members, memberBatch) {
		subs := make([]authz.ObjectID, len(chunk))
		want := make(map[string]bool, len(chunk))
		for i, k := range chunk {
			g, err := authz.ParseObjectID(k)
			if err != nil {
				return &runFailure{reason: FailInternal}
			}
			subs[i], want[k] = g, true
		}
		q, err := report.Resolve(def, "members", report.RunParams{Subjects: subs}, ds)
		if err != nil {
			return &runFailure{reason: FailInternal}
		}
		cq, err := reportsql.Compile(q, sqlDS, scope, reportsql.Inputs{Now: now})
		if err != nil {
			return err
		}
		var keys, sides, names []string
		var guids []string
		flush := func(ctx context.Context) error {
			if len(keys) == 0 {
				return nil
			}
			if _, err := t.Exec(ctx, insertMembers, r.ID.String(), keys, sides, names, guids); err != nil {
				return err
			}
			keys, sides, names, guids = keys[:0], sides[:0], names[:0], guids[:0]
			return nil
		}
		_, err = reportsql.Exec(ctx, t, cq, BatchSize, func(ctx context.Context, rows []report.Row) error {
			for _, row := range rows {
				key := report.GUIDString(row.Cells[0].GUID())
				side := row.Cells[2].Text()
				if !want[key] || (side != "add" && side != "remove") || row.Cells[1].GUID().IsZero() {
					return errors.New("run: a member read returned a row it was not asked for")
				}
				keys, sides = append(keys, key), append(sides, side)
				names, guids = append(names, row.Cells[3].Text()), append(guids, report.GUIDString(row.Cells[1].GUID()))
			}
			return flush(ctx)
		})
		if err != nil {
			if errors.Is(err, reportsql.ErrQueryTimeout) {
				return &runFailure{reason: FailQueryTimeout}
			}
			return err
		}
	}
	return nil
}
