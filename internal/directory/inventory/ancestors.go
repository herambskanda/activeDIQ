package inventory

import "github.com/skenzeriq/activediq/internal/platform/tablekind"

// inventory_ancestors is the tenant-led ancestor edge table of ADR-0018, a derived projection of
// directory_objects.ancestry maintained only by the statement-level triggers of migration 0094.
var _ = tablekind.Declare(tablekind.Table{Name: "public.inventory_ancestors", Entity: "DM-16", Kind: tablekind.Directory})
