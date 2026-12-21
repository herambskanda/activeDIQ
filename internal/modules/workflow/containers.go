package workflow

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/report"
	"github.com/skenzeriq/activediq/internal/platform/searchkey"
	dbstore "github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/reportsql"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// containerRef names the planned parent of a create.
type containerRef struct{ connection, object string }

// containerNames reads the DN of each planned parent from the synced inventory, through the inventory's
// units dataset and the report compiler, so the viewer's directory.read scope applies and no inventory SQL
// is written here. A parent the inventory does not hold, or the viewer may not read, is absent.
func containerNames(ctx context.Context, tx dbstore.Tx, tid tenant.ID, scope authz.ReadScope, refs []containerRef) (map[containerRef]string, error) {
	i := slices.IndexFunc(inventory.Datasets(), func(d report.Dataset) bool { return d.ID == inventory.DatasetOUs })
	if i < 0 {
		return nil, errors.New("workflow: the units dataset is missing")
	}
	src := inventory.Datasets()[i]
	// A user is also created in a plain container (CN=Users), which the units report leaves out.
	src.Base.Where = report.SQL("{t}.kind IN ('ou', 'container') AND {t}.state = 'live'")
	schema, err := reportsql.CatalogSchema(ctx, tx)
	if err != nil {
		return nil, fmt.Errorf("workflow: container schema: %w", err)
	}
	reg, err := reportsql.NewRegistry(reportsql.Options{Schema: schema, SecretKey: inventory.SecretKey}, src)
	if err != nil {
		return nil, fmt.Errorf("workflow: container dataset: %w", err)
	}
	ds, ok := reg.Dataset(inventory.DatasetOUs)
	if !ok {
		return nil, errors.New("workflow: the units dataset did not register")
	}
	out := make(map[containerRef]string, len(refs))
	for _, ref := range refs {
		conn, err := authz.ParseObjectID(ref.connection)
		if err != nil {
			continue
		}
		object, err := authz.ParseObjectID(ref.object)
		if err != nil {
			continue
		}
		where := report.And{Terms: []report.Expr{
			report.Cmp{Column: "object_guid", Op: report.OpEq, Value: report.GUIDV(object)},
			report.Cmp{Column: "connection_id", Op: report.OpEq, Value: report.GUIDV(conn)},
		}}
		def := report.Definition{ID: "request-container", Version: 1, Category: report.CategoryUsers, Title: "Container", Dataset: inventory.DatasetOUs,
			Columns: []report.ColumnID{"dn"}, Presets: []report.Preset{{ID: "one", Where: where, Sort: []report.SortKey{{Column: "dn", Dir: report.Asc}}}}}
		rq, err := report.Resolve(def, "one", report.RunParams{}, src)
		if err != nil {
			return nil, fmt.Errorf("workflow: container read: %w", err)
		}
		cq, err := reportsql.Compile(rq, ds, scope, reportsql.Inputs{Now: time.Now(), Limit: 1})
		if err != nil {
			return nil, fmt.Errorf("workflow: container read: %w", err)
		}
		rows, err := reportsql.ExecAll(ctx, tx, cq, 1)
		if err != nil {
			return nil, fmt.Errorf("workflow: container read: %w", err)
		}
		if len(rows) == 1 && len(rows[0].Cells) == 1 && rows[0].Cells[0].Kind() == report.CellText {
			out[ref] = rows[0].Cells[0].Text()
		}
	}
	return out, nil
}

// containers resolves the planned parents of one page of rows for the viewer. A viewer with no directory
// read scope sees no container.
func (h *Handlers) containers(ctx context.Context, tx dbstore.Tx, tid tenant.ID, principal string, refs []containerRef) (map[containerRef]string, error) {
	if h.Scopes == nil || len(refs) == 0 {
		return nil, nil
	}
	scope, err := h.Scopes.For(ctx, tx, tid, humanChain(principal), searchkey.DirectoryRead)
	if errors.Is(err, authz.ErrOwnerDead) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("workflow: read scope: %w", err)
	}
	return containerNames(ctx, tx, tid, scope, refs)
}

func humanChain(principal string) authority.Chain {
	return authority.Chain{Requester: authority.Principal{ID: authority.PrincipalID(principal), Kind: authority.Human}}
}
