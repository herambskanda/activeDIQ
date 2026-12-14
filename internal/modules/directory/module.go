package directory

import (
	"context"
	"fmt"
	"time"

	dirsvc "github.com/skenzeriq/activediq/internal/directory"
	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/directory/search"
	"github.com/skenzeriq/activediq/internal/modules/directory/api"
	"github.com/skenzeriq/activediq/internal/platform"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/capability"
	"github.com/skenzeriq/activediq/internal/platform/keys"
	"github.com/skenzeriq/activediq/internal/platform/module"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
	"github.com/skenzeriq/activediq/internal/platform/report"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/reportsql"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// ModuleID is the module's ID, its OpenAPI tag and its web module ID.
const ModuleID module.ID = "directory"

// schemaTimeout bounds the schema-catalogue read universal search compiles its index from.
const schemaTimeout = time.Minute

// Module is the directory module. It builds its services in Register from the kernel's ports
// (platform.Deps) and the directory services, and contributes its routes (EP-2) and its permission
// (EP-6) through the Registrar (ADR-0013).
type Module struct {
	deps platform.Deps
	dir  dirsvc.Services
}

// New builds the module. Every module constructor receives the same two values (ADR-0003 rule 4).
func New(deps platform.Deps, dir dirsvc.Services) *Module { return &Module{deps: deps, dir: dir} }

// ID implements module.Module.
func (*Module) ID() module.ID { return ModuleID }

// Requires implements module.Module: directory queries serve either directory kind.
func (*Module) Requires() []capability.ID { return nil }

// Register implements module.Module. The permission is always registered. The routes are mounted only
// when the install has a connector source (an unconfigured module registers nothing for its routes, it
// does not hand the host a handler that cannot answer).
func (m *Module) Register(r *module.Registrar) error {
	if err := r.Permission(ReadPermission); err != nil {
		return err
	}
	if m.dir.Source == nil {
		return nil
	}
	h, err := m.handlers()
	if err != nil {
		return err
	}
	return r.API(api.Bind(h))
}

// handlers builds the service behind the routes: universal search over the inventory (T-1096, ADR-0011).
//
// Search is trimmed to Deps.ReadScopes (rbac.ReadScopes behind a transaction, T-0916); until the
// composition root binds it every search is refused (fail closed), never unscoped.
func (m *Module) handlers() (Handlers, error) {
	if m.dir.Connection == nil || m.deps.DB == nil || m.deps.ReadScopes == nil {
		return Handlers{}, fmt.Errorf("directory: module needs the connection registry, the store and the read-scope producer")
	}
	// A nil *keys.KeySource must not reach buildSearch as a typed-nil interface (its nil guard would never fire).
	if m.deps.Keys == nil {
		return Handlers{}, fmt.Errorf("directory: universal search needs key custody for the cursor key")
	}
	scopes := txScopes{db: m.deps.DB, rs: m.deps.ReadScopes}
	ss, err := buildSearch(m.deps.DB, scopes, m.deps.Keys)
	if err != nil {
		return Handlers{}, err
	}
	sch, err := catalogSchema(m.deps.DB)
	if err != nil {
		return Handlers{}, err
	}
	or, err := inventory.NewObjectReader(sch)
	if err != nil {
		return Handlers{}, fmt.Errorf("directory: object read: %w", err)
	}
	hr, err := inventory.NewObjectHistoryReader(sch)
	if err != nil {
		return Handlers{}, fmt.Errorf("directory: object history: %w", err)
	}
	objects := ObjectService{DB: m.deps.DB, Scopes: scopes, Reader: or, History: hr, MemberReader: or, Fresh: inventory.NewReader(m.deps.DB, nil), Now: time.Now}
	history := HistoryService{DB: m.deps.DB, Scopes: scopes, Reader: hr, Cursors: cursorKeys{db: m.deps.DB, deks: m.deps.Keys}}
	er, err := inventory.NewExplorerReader(sch)
	if err != nil {
		return Handlers{}, fmt.Errorf("directory: explorer: %w", err)
	}
	explorer := ExplorerService{DB: m.deps.DB, Scopes: scopes, Reader: er, Fresh: inventory.NewReader(m.deps.DB, nil),
		Cursors: cursorKeys{db: m.deps.DB, deks: m.deps.Keys}, Now: time.Now}
	return Handlers{Searcher: ss, Objects: objects, Members: objects, History: history, Explorer: explorer}, nil
}

// txScopes adapts the shared read-scope producer, which reads in a caller's transaction, to the
// ReadScopes port the handlers and search hold: it opens the tenant transaction the producer needs.
// The producer is bound after Boot; until then every call is refused (fail closed), never unscoped.
type txScopes struct {
	db *store.DB
	rs rbac.ReadScopeProducer
}

var _ ReadScopes = txScopes{}

// ReadScope implements ReadScopes.
func (s txScopes) ReadScope(ctx context.Context, tid tenant.ID, chain authority.Chain, perm authz.Permission) (authz.ReadScope, error) {
	var out authz.ReadScope
	err := s.db.WithTenant(ctx, tid, func(ctx context.Context, tx store.Tx) (err error) {
		out, err = s.rs.For(ctx, tx, tid, chain, perm)
		return err
	})
	if err != nil {
		return authz.ReadScope{}, err
	}
	return out, nil
}

// buildSearch composes universal search (ADR-0011): the inventory index registered against the live schema,
// the one read-scope producer through the T-0987 port, the inventory's freshness, and a cursor key.
//
// The cursor key comes from key custody (cursorKeys): a "show all" cursor survives a restart and pages on
// any node. Without key custody wired the module refuses to build search, never falls back to a local key.
func buildSearch(db *store.DB, scopes search.ReadScopes, deks tenantDEKs) (*search.Service, error) {
	if scopes == nil {
		return nil, fmt.Errorf("directory: universal search needs the read-scope producer")
	}
	if deks == nil {
		return nil, fmt.Errorf("directory: universal search needs key custody for the cursor key")
	}
	sch, err := catalogSchema(db)
	if err != nil {
		return nil, err
	}
	idx, err := inventory.NewSearcher(sch)
	if err != nil {
		return nil, fmt.Errorf("directory: universal search: %w", err)
	}
	return &search.Service{DB: db, Scopes: scopes, Index: idx, Fresh: searchFreshness{r: inventory.NewReader(db, nil)}, Cursors: cursorKeys{db: db, deks: deks}}, nil
}

// catalogSchema reads the live schema catalogue the search index compiles against. Register has no
// context, so the read is bounded by schemaTimeout.
func catalogSchema(db *store.DB) (reportsql.Schema, error) {
	ctx, cancel := context.WithTimeout(context.Background(), schemaTimeout)
	defer cancel()
	var sc reportsql.Schema
	err := db.WithPlatform(ctx, "directory: read the schema catalogue to compile the search index", func(ctx context.Context, tx store.Tx) error {
		var err error
		sc, err = reportsql.CatalogSchema(ctx, tx)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("directory: search schema: %w", err)
	}
	return sc, nil
}

// searchFreshness answers the as-of of a search from the inventory's sync watermarks (D6), over the
// connections the caller's scopes reach.
type searchFreshness struct{ r *inventory.Reader }

func (f searchFreshness) AsOf(ctx context.Context, tid tenant.ID, cs []authz.ObjectID, now time.Time) (time.Time, error) {
	q := inventory.FreshnessQuery{Now: now}
	for _, c := range cs {
		q.Connections = append(q.Connections, inventory.ConnectionID(report.GUIDString(c)))
	}
	res, err := f.r.Freshness(ctx, tid, q)
	if err != nil {
		return time.Time{}, err
	}
	return res.Label.AsOf, nil
}

// tenantDEKs is the read side of key custody: *keys.KeySource.
type tenantDEKs interface {
	DEK(ctx context.Context, tx store.Tx, tid tenant.ID, version uint32) (keys.DEK, error)
}

// cursorKeyPurpose is the derivation purpose of the search cursor HMAC key.
const cursorKeyPurpose = "search.cursor.hmac.v1"

// cursorKeys is search.CursorKeys over key custody: a subkey of the tenant's active DEK (HKDF), so it is the
// same on every node and after a restart, differs per tenant, and is independent of every other use of the
// DEK. Nothing is cached: a shredded or rotated DEK takes effect on the next search, and the DEK lives only
// for the derivation. A rotation retires the cursors in flight; the admin searches again.
type cursorKeys struct {
	db   *store.DB
	deks tenantDEKs
}

var _ search.CursorKeys = cursorKeys{}

// CursorKey implements search.CursorKeys.
func (k cursorKeys) CursorKey(ctx context.Context, tid tenant.ID) ([]byte, error) {
	var key []byte
	err := k.db.WithTenant(ctx, tid, func(ctx context.Context, tx store.Tx) error {
		dek, err := k.deks.DEK(ctx, tx, tid, 0)
		if err != nil {
			return err
		}
		defer dek.Destroy()
		key, err = dek.Derive(tid, cursorKeyPurpose, 32)
		return err
	})
	return key, err
}
