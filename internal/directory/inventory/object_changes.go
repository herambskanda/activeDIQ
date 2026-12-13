package inventory

import (
	"context"
	"fmt"
	"regexp"

	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/report"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/reportsql"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// MaxObjectChangesLimit is the largest history page.
const MaxObjectChangesLimit = reportsql.MaxObjectHistoryLimit

// ObjectChange, ObjectChangesAfter and ObjectHeader are the history statement's own row types: this package
// builds no statement of its own for the history (M2a-F4 decision 1), it only registers the source and maps
// the URL kind.
type (
	ObjectChange       = reportsql.ObjectHistoryItem
	ObjectChangesAfter = reportsql.ObjectHistoryAfter
	ObjectHeader       = reportsql.ObjectHistoryHeader
)

// urlKindStored maps the URL kind of the object page to the stored kinds it covers (decision 7): users covers
// user and inetorgperson; any other stored kind is not found under any URL kind.
var urlKindStored = map[string][]string{
	ObjectKindUsers:     {"user", "inetorgperson"},
	ObjectKindGroups:    {"group"},
	ObjectKindComputers: {"computer"},
	ObjectKindContacts:  {"contact"},
}

// ObjectChangesRequest names one object's history page. ChangeKinds and Text were validated by the caller
// (kinds against the contract, Text built with store.LikePattern).
type ObjectChangesRequest struct {
	Kind       string
	Object     authz.ObjectID
	Connection *authz.ObjectID
	// ChangeKinds is the type facet; empty means every kind.
	ChangeKinds []string
	Text        *store.LikePattern
	After       *ObjectChangesAfter
	// Limit is the page size, 1..MaxObjectChangesLimit.
	Limit int
}

// ObjectChanges is one page of an object's history, newest first.
type ObjectChanges struct {
	Header    ObjectHeader
	Ambiguous bool
	Items     []ObjectChange
	// More says older changes exist; Resume is where the next page starts.
	More   bool
	Resume *ObjectChangesAfter
}

// ObjectHistoryReader reads one object's history through reportsql.CompileObjectHistory. No scope SQL is written
// in this package.
type ObjectHistoryReader struct {
	src reportsql.ObjectHistorySource
}

// ListObjectChanges answers one page of the history of req's object, trimmed to scope in the statement. tx is
// the caller's tenant transaction and tid its tenant. Every miss (missing, out of scope, another tenant,
// another kind, a connection that does not hold it) is ErrObjectNotFound, and an empty history is not a miss.
func (r *ObjectHistoryReader) ListObjectChanges(ctx context.Context, tx store.Tx, tid tenant.ID, scope authz.ReadScope, req ObjectChangesRequest) (ObjectChanges, error) {
	if r == nil {
		return ObjectChanges{}, ErrNotConfigured
	}
	if err := checkTenant(ctx, tx, tid); err != nil {
		return ObjectChanges{}, err
	}
	kinds, ok := urlKindStored[req.Kind]
	if !ok {
		return ObjectChanges{}, ErrObjectNotFound
	}
	q := reportsql.ObjectHistoryQuery{Object: report.GUIDString(req.Object), ObjectKinds: kinds, ChangeKinds: req.ChangeKinds, Text: req.Text,
		After: req.After, Limit: req.Limit, Scope: scope}
	if req.Connection != nil {
		q.Connection = report.GUIDString(*req.Connection)
	}
	st, err := reportsql.CompileObjectHistory(r.src, q)
	if err != nil {
		return ObjectChanges{}, fmt.Errorf("inventory: object history: %w", err)
	}
	res, err := reportsql.ExecObjectHistory(ctx, tx, st)
	if err != nil {
		return ObjectChanges{}, fmt.Errorf("inventory: object history: %w", err)
	}
	if !res.Found {
		return ObjectChanges{}, ErrObjectNotFound
	}
	return ObjectChanges{Header: res.Header, Ambiguous: res.Ambiguous, Items: res.Items, More: res.More, Resume: res.Resume}, nil
}

// tombstoneSuffix is what AD appends to a deleted object's RDN ("\nDEL:<guid>"), raw or DN-escaped.
var tombstoneSuffix = regexp.MustCompile(`(?i)(\n|\\0A)DEL:[0-9a-f-]{36}$`)

// liveName is the name a tombstone had before AD mangled it.
func liveName(n string) string { return tombstoneSuffix.ReplaceAllString(n, "") }

// DeletedObject is what the object page shows of a deleted object: the header of its history, which the caller's
// scope already admitted. The per-kind datasets hold live objects only. ok is false for any other state, so a
// live object those datasets leave out stays not found. urlKind is the kind the history was read under.
func DeletedObject(h ObjectChanges, urlKind string) (o Object, ok bool) {
	spec, known := objectKinds[urlKind]
	if !known || h.Header.State != "deleted" {
		return Object{}, false
	}
	name := liveName(h.Header.Name)
	return Object{Connection: h.Header.Connection, Object: h.Header.Object, Kind: spec.kind, State: h.Header.State,
		DisplayName: name, Name: name, DN: h.Header.DN, ObservedAt: h.Header.ObservedAt, Ambiguous: h.Ambiguous}, true
}
