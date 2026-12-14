package inventory

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/report"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/reportsql"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// ErrObjectNotFound is the one answer of ObjectReader for an object the caller may not see or that does not
// exist: out of scope, missing, another tenant, a GUID of another kind than the URL's, an empty scope and a
// connection that does not hold it all return it, so the answer is no existence oracle (M2a-F4 D2).
var ErrObjectNotFound = errors.New("inventory: object not found")

// The URL kinds of the object page, in the order of the contract's DirectoryObjectPathKind.
const (
	ObjectKindUsers     = "users"
	ObjectKindGroups    = "groups"
	ObjectKindComputers = "computers"
	ObjectKindContacts  = "contacts"
)

// maxObjectRows bounds one read: more than one admitted live row for a GUID means the GUID is live in more than
// one connection; sixteen is more than a tenant has connections the caller reaches.
const maxObjectRows = 16

// ObjectRequest names one object by the URL's kind and GUID, optionally narrowed to one connection.
type ObjectRequest struct {
	// Kind is the URL kind: users, groups, computers or contacts. Any other value is not found.
	Kind   string
	Object authz.ObjectID
	// Connection, when set, picks the row of that connection.
	Connection *authz.ObjectID
}

// Object is what the object page shows of one stored object. Every field is a stored fact; a field the sync did
// not read is empty (strings, nil pointers, zero times), never a guess.
type Object struct {
	Connection, Object, Kind, State string
	DisplayName, Name, DN           string
	SAMAccountName, UPN, Mail       string
	// SID is the objectSid in text form; "" for a kind that has none (contacts).
	SID                        string
	Title, Department, Company string
	// Manager is the manager's name when the manager is in the caller's scope; "" otherwise.
	Manager string
	// ParentName is the container the object sits in, when it is in the caller's scope.
	ParentName            string
	GroupScope, GroupType string
	OperatingSystem       string
	Enabled               *bool
	Locked                *bool
	PasswordExpiresAt     time.Time
	AccountExpiresAt      time.Time
	ObservedAt            time.Time
	// Ambiguous: the GUID had more than one admitted live row and the newest was chosen.
	Ambiguous bool
}

type objectKindSpec struct {
	dataset report.DatasetID
	kind    string
	cols    []report.ColumnID
	// only narrows a dataset wider than the URL kind to the stored kinds of urlKindStored.
	only []report.Expr
}

var objectKinds = map[string]objectKindSpec{
	ObjectKindUsers: {DatasetUsers, "user", []report.ColumnID{"object_guid", "connection_id", "dn", "display_name", "sam_account_name", "sid", "user_principal_name",
		"mail", "title", "department", "company", "manager_name", "manager_in_scope", "enabled", "locked_out", "password_state", "password_expires_at", "account_expired",
		"account_expires", "ou_path", "parent_in_scope", "observed_at"}, nil},
	ObjectKindComputers: {DatasetComputers, "computer", []report.ColumnID{"object_guid", "connection_id", "dn", "name", "sam_account_name", "sid",
		"enabled", "operating_system", "ou_path", "parent_in_scope", "observed_at"},
		// The computers dataset also holds gMSAs, which the history does not serve: a gMSA is not found here (plan section 4).
		[]report.Expr{report.Cmp{Column: "managed_service_account", Op: report.OpEq, Value: report.BoolV(false)}}},
	ObjectKindGroups: {DatasetGroups, "group", []report.ColumnID{"object_guid", "connection_id", "dn", "name", "display_name", "sam_account_name", "sid",
		"group_scope", "group_type", "observed_at"}, nil},
	ObjectKindContacts: {DatasetContacts, "contact", []report.ColumnID{"object_guid", "connection_id", "dn", "name", "display_name", "mail", "company", "observed_at"}, nil},
}

// ObjectReader reads one object for the object page through reportsql.Compile over the existing per-kind
// datasets (M2a-F4 D1). The datasets are registered here in a private registry: Datasets() and the report
// catalog do not change, and no scope SQL is written in this package.
type ObjectReader struct {
	byKind map[string]objectDataset
	// members is the group_members dataset of ReadGroupMembers.
	members objectDataset
}

type objectDataset struct {
	spec objectKindSpec
	src  report.Dataset
	ds   reportsql.Dataset
}

// NewObjectReader compiles the four per-kind datasets against the live schema.
func NewObjectReader(sch reportsql.Schema) (*ObjectReader, error) {
	var srcs []report.Dataset
	byID := map[report.DatasetID]report.Dataset{}
	for _, d := range Datasets() {
		byID[d.ID] = d
	}
	for _, spec := range objectKinds {
		d, ok := byID[spec.dataset]
		if !ok {
			return nil, fmt.Errorf("inventory: object dataset %q missing", spec.dataset)
		}
		if slices.Contains(spec.cols, "sid") {
			// Added to this private copy only: the report catalog and Datasets() do not change.
			d.Columns = append(slices.Clone(d.Columns), derived("sid", "SID", report.TypeText, report.SQL("{t}.sid_text"), opsText))
			byID[spec.dataset] = d
		}
		srcs = append(srcs, d)
	}
	srcs = append(srcs, byID[DatasetGroupMembers])
	reg, err := reportsql.NewRegistry(reportsql.Options{Schema: sch, SecretKey: SecretKey}, srcs...)
	if err != nil {
		return nil, fmt.Errorf("inventory: object datasets: %w", err)
	}
	r := &ObjectReader{byKind: map[string]objectDataset{}}
	for url, spec := range objectKinds {
		ds, ok := reg.Dataset(spec.dataset)
		if !ok {
			return nil, fmt.Errorf("inventory: object dataset %q missing", spec.dataset)
		}
		r.byKind[url] = objectDataset{spec: spec, src: byID[spec.dataset], ds: ds}
	}
	ds, ok := reg.Dataset(DatasetGroupMembers)
	if !ok {
		return nil, fmt.Errorf("inventory: object dataset %q missing", DatasetGroupMembers)
	}
	r.members = objectDataset{src: byID[DatasetGroupMembers], ds: ds}
	return r, nil
}

// ReadObject answers the object of req, trimmed to scope by the report compiler. tx is the caller's tenant
// transaction and tid its tenant. now is the instant the derived states are evaluated at. It reads live objects
// only (DeletedObject answers for a deleted one). Every miss is ErrObjectNotFound; one statement decides
// admission, so missing and hidden cost the same.
func (r *ObjectReader) ReadObject(ctx context.Context, tx store.Tx, tid tenant.ID, scope authz.ReadScope, now time.Time, req ObjectRequest) (Object, error) {
	if r == nil {
		return Object{}, ErrNotConfigured
	}
	if err := checkTenant(ctx, tx, tid); err != nil {
		return Object{}, err
	}
	od, ok := r.byKind[req.Kind]
	if !ok {
		return Object{}, ErrObjectNotFound
	}
	terms := append([]report.Expr{report.Cmp{Column: "object_guid", Op: report.OpEq, Value: report.GUIDV(req.Object)}}, od.spec.only...)
	if req.Connection != nil {
		terms = append(terms, report.Cmp{Column: "connection_id", Op: report.OpEq, Value: report.GUIDV(*req.Connection)})
	}
	def := report.Definition{ID: report.DefinitionID("object-read-" + req.Kind), Version: 1, Category: report.CategoryUsers, Title: "Object read", Dataset: od.spec.dataset,
		Columns: od.spec.cols, Presets: []report.Preset{{ID: "one", Where: report.And{Terms: terms}, Sort: []report.SortKey{{Column: "observed_at", Dir: report.Desc}}}}}
	rq, err := report.Resolve(def, "one", report.RunParams{}, od.src)
	if err != nil {
		return Object{}, fmt.Errorf("inventory: object read: %w", err)
	}
	cq, err := reportsql.Compile(rq, od.ds, scope, reportsql.Inputs{Now: now, Limit: maxObjectRows})
	if err != nil {
		return Object{}, fmt.Errorf("inventory: object read: %w", err)
	}
	rows, err := reportsql.ExecAll(ctx, tx, cq, maxObjectRows)
	if err != nil {
		return Object{}, fmt.Errorf("inventory: object read: %w", err)
	}
	if len(rows) == 0 {
		return Object{}, ErrObjectNotFound
	}
	o := objectFromRow(od.spec, rows[0])
	o.Ambiguous = len(rows) > 1
	return o, nil
}

func objectFromRow(spec objectKindSpec, row report.Row) Object {
	cell := func(id report.ColumnID) report.Cell {
		for i, c := range spec.cols {
			if c == id && i < len(row.Cells) {
				return row.Cells[i]
			}
		}
		return report.Unknown()
	}
	text := func(id report.ColumnID) string {
		if c := cell(id); c.Kind() == report.CellText {
			return c.Text()
		}
		return ""
	}
	enum := func(id report.ColumnID) string {
		if c := cell(id); c.Kind() == report.CellEnum {
			return c.Text()
		}
		return ""
	}
	flag := func(id report.ColumnID) bool {
		c := cell(id)
		return c.Kind() == report.CellBool && c.Bool()
	}
	at := func(id report.ColumnID) time.Time {
		if c := cell(id); c.Kind() == report.CellTime {
			return c.Time()
		}
		return time.Time{}
	}
	o := Object{Kind: spec.kind, State: "live", DN: text("dn"), DisplayName: text("display_name"), SAMAccountName: text("sam_account_name"), SID: text("sid"),
		UPN: text("user_principal_name"), Mail: text("mail"), Title: text("title"), Department: text("department"), Company: text("company"),
		OperatingSystem: text("operating_system"), ObservedAt: at("observed_at")}
	if c := cell("object_guid"); c.Kind() == report.CellGUID {
		o.Object = report.GUIDString(c.GUID())
	}
	if c := cell("connection_id"); c.Kind() == report.CellGUID {
		o.Connection = report.GUIDString(c.GUID())
	}
	o.Name = text("name")
	if o.Name == "" {
		o.Name = o.SAMAccountName
	}
	if o.DisplayName == "" {
		o.DisplayName = o.Name
	}
	if c := cell("enabled"); c.Kind() == report.CellBool {
		b := c.Bool()
		o.Enabled = &b
	}
	switch enum("locked_out") {
	case "locked":
		b := true
		o.Locked = &b
	case "not_locked":
		b := false
		o.Locked = &b
	}
	if enum("password_state") == "expires" {
		o.PasswordExpiresAt = at("password_expires_at")
	}
	if s := enum("account_expired"); s == "expired" || s == "not_expired" {
		o.AccountExpiresAt = at("account_expires")
	}
	// The manager and the parent are names of other objects: the dataset masks them outside the caller's scope and
	// says so in an explicit flag (manager_in_scope, parent_in_scope). Only a name whose flag is true is shown; a
	// masked, unresolved or flagless name is dropped, so the page never shows a name the caller may not read, and a
	// real name that starts with "(" is not mistaken for a mask.
	if m := text("manager_name"); m != "" && flag("manager_in_scope") {
		o.Manager = m
	}
	if p := text("ou_path"); p != "" && flag("parent_in_scope") {
		o.ParentName = p[strings.LastIndex(p, "/")+1:]
	}
	o.GroupScope, o.GroupType = enum("group_scope"), enum("group_type")
	return o
}
