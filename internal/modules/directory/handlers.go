package directory

import (
	"context"
	"log/slog"

	"github.com/skenzeriq/activediq/internal/modules/directory/api"
	"github.com/skenzeriq/activediq/internal/platform/apihost"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// ReadScopes produces the caller's directory read scope for one permission: the one producer search
// and reports share (m2-plan decision 4). The composition root implements it over rbac.ReadScopes,
// opening the transaction the producer needs; this package never renders a scope itself.
type ReadScopes interface {
	ReadScope(ctx context.Context, tid tenant.ID, chain authority.Chain, perm authz.Permission) (authz.ReadScope, error)
}

// Handlers implements api.Handlers: universal search over the inventory (searchDirectory, ADR-0011) and
// the Explorer reads. The tenant comes from the authenticated principal; results are trimmed to the
// principal's ReadScope for directory.read by the search service.
type Handlers struct {
	// Searcher answers searchDirectory (universal search over the inventory, T-1096). Nil refuses every search.
	Searcher UniversalSearch
	// Objects answers getDirectoryObject (M2a-F4 S2). Nil refuses every read.
	Objects ObjectReads
	// Members answers listDirectoryGroupMembers (M2a-F4 S5). Nil refuses every read.
	Members GroupMemberReads
	// History answers listDirectoryObjectHistory (M2a-F4 S3). Nil refuses every read.
	History HistoryReads
	// Explorer answers the AD Explorer reads (ADM-004). Nil refuses every read.
	Explorer ExplorerReads
	Log      *slog.Logger
}

var _ api.Handlers = Handlers{}

// Bind returns the tag's routes for apihost.Build.
func (h Handlers) Bind() apihost.TagHandlers { return api.Bind(h) }

func (h Handlers) log() *slog.Logger {
	if h.Log != nil {
		return h.Log
	}
	return slog.Default()
}
