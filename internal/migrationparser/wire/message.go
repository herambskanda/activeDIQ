package wire

import (
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// Hello is the parser's first frame.
type Hello struct {
	Version int `json:"version"`
}

// Job tells the parser what it is about to read. It carries no tenant, job or file name.
type Job struct {
	Version int     `json:"version"`
	Kind    string  `json:"kind"`
	Secrets Secrets `json:"secrets,omitzero"`
	// Columns asks a table format for one KindColumn record per header cell and no row records, so
	// that no cell value of a data row leaves the parser.
	Columns bool `json:"columns,omitzero"`
}

// KindColumn is the kind of a header-column record.
const KindColumn = "csv_column"

// Done ends a successful parse. Records is the number of Record frames sent.
type Done struct {
	Records int `json:"records"`
}

// Failure is a parser's typed refusal of a file. The host records Code only as ClosedCode returns it.
type Failure struct {
	Code  string   `json:"code"`
	Where Location `json:"where,omitzero"`
}

// Location says where a file was refused. It never holds a value of the file.
type Location struct {
	// Entry is an archive entry name, quoted to printable ASCII by the parser: it is attacker text, which
	// the host drops.
	Entry string `json:"entry,omitzero"`
	// Label is the entry of the secret list that matched.
	Label  string `json:"label,omitzero"`
	Sheet  int    `json:"sheet,omitzero"`
	Row    int    `json:"row,omitzero"`
	Column int    `json:"column,omitzero"`
}

// MaxEntry bounds Location.Entry.
const MaxEntry = 256

var labelRe = regexp.MustCompile(`^[a-z0-9 ]{0,100}$`)

// Valid reports whether a Location received from a parser is within its bounds.
func (l Location) Valid() bool {
	if len(l.Entry) > MaxEntry || !labelRe.MatchString(l.Label) || l.Sheet < 0 || l.Row < 0 || l.Column < 0 {
		return false
	}
	for i := range len(l.Entry) {
		if l.Entry[i] < 0x20 || l.Entry[i] > 0x7e {
			return false
		}
	}
	return true
}

// String is the location as recorded in the audit trail; "" when there is none. It never holds Entry.
func (l Location) String() string {
	var p []string
	for _, n := range []struct {
		name string
		v    int
	}{{"sheet", l.Sheet}, {"row", l.Row}, {"column", l.Column}} {
		if n.v > 0 {
			p = append(p, fmt.Sprintf("%s=%d", n.name, n.v))
		}
	}
	if l.Label != "" {
		p = append(p, "label="+l.Label)
	}
	return strings.Join(p, " ")
}

// CodeFormatNotSupported is the Failure of a kind the parser binary has no parser for.
const CodeFormatNotSupported = "format_not_supported"

// CodeOther is what ClosedCode returns for a code outside the vocabulary.
const CodeOther = "other"

// codes is the closed vocabulary of Failure.Code: the refusals of the shipped parsers.
var codes = []string{
	CodeFormatNotSupported, "cell_too_long", "control_character", "csv_malformed", "doctype_refused", "empty_file",
	"file_too_large", "invalid_encoding", "nesting_too_deep", "row_too_large", "secret_column", "too_many_cells",
	"too_many_columns", "too_many_rows", "unsupported_encoding", "xlsm_refused", "xlsx_malformed",
	"zip_duplicate_entry", "zip_encrypted", "zip_entry_name", "zip_link", "zip_method", "zip_nested_archive",
	"zip_ratio", "zip_size_mismatch", "zip_too_large", "zip_too_many_entries",
}

// ClosedCode returns c when it is in the vocabulary and CodeOther otherwise. A parser chooses c, and a
// well-formed code can still spell out a value of the file.
func ClosedCode(c string) string {
	if slices.Contains(codes, c) {
		return c
	}
	return CodeOther
}

// The declared verdicts a parser may give. The server may only make them stricter.
const (
	DeclaredExact        = "exact"
	DeclaredChanged      = "changed"
	DeclaredNotSupported = "not_supported"
)

// Diff is one before/after difference of a changed item.
type Diff struct {
	Field  string `json:"field"`
	Source string `json:"source"`
	Ours   string `json:"ours"`
}

// Grant is one privilege a parsed item would carry.
type Grant struct {
	Permission  string   `json:"permission"`
	TenantOwner bool     `json:"tenantOwner,omitzero"`
	Scope       []string `json:"scope,omitzero"`
}

// Record is one parsed item. It is hostile input until Decode accepted it.
type Record struct {
	Ref         string         `json:"ref"`
	Kind        string         `json:"kind"`
	Name        string         `json:"name"`
	Declared    string         `json:"declared"`
	Diff        []Diff         `json:"diff,omitzero"`
	Script      string         `json:"script,omitzero"`
	Credential  bool           `json:"credential,omitzero"`
	RawSQL      bool           `json:"rawSql,omitzero"`
	OpenRequest bool           `json:"openRequest,omitzero"`
	Config      jsontext.Value `json:"config,omitzero"`
	Grants      []Grant        `json:"grants,omitzero"`
}

// Record limits.
const (
	maxRef    = 512
	maxName   = 1024
	maxText   = 64 << 10 // script, diff values
	maxConfig = 64 << 10
	maxList   = 1024
)

// ErrSchema is a message that does not match the versioned schema.
var ErrSchema = errors.New("wire: message does not match the schema")

var kindRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// ValidCode reports whether c is a well-formed code or kind name.
func ValidCode(c string) bool { return kindRe.MatchString(c) }

// Encode marshals a message.
func Encode(v any) ([]byte, error) { return jsonv2.Marshal(v) }

// Decode strictly unmarshals a message: unknown and duplicate members and invalid UTF-8 are refused. The
// error never quotes the payload.
func Decode(p []byte, v any) error {
	if err := jsonv2.Unmarshal(p, v, jsonv2.RejectUnknownMembers(true)); err != nil {
		return ErrSchema
	}
	return nil
}

// DecodeRecord decodes and validates one Record.
func DecodeRecord(p []byte) (Record, error) {
	var r Record
	if err := Decode(p, &r); err != nil {
		return Record{}, err
	}
	if err := r.validate(); err != nil {
		return Record{}, err
	}
	return r, nil
}

func text(s string, min, max int) bool { return len(s) >= min && len(s) <= max && utf8.ValidString(s) }

func (r Record) validate() error {
	bad := func(field string) error { return fmt.Errorf("%w: field %s", ErrSchema, field) }
	switch {
	case !text(r.Ref, 1, maxRef):
		return bad("ref")
	case !ValidCode(r.Kind):
		return bad("kind")
	case !text(r.Name, 0, maxName):
		return bad("name")
	case !text(r.Script, 0, maxText):
		return bad("script")
	case len(r.Diff) > maxList:
		return bad("diff")
	case len(r.Grants) > maxList:
		return bad("grants")
	case len(r.Config) > maxConfig || len(r.Config) > 0 && r.Config.Kind() != '{':
		return bad("config")
	}
	switch r.Declared {
	case DeclaredExact, DeclaredNotSupported:
	case DeclaredChanged:
		if len(r.Diff) == 0 {
			return bad("diff")
		}
	default:
		return bad("declared")
	}
	for _, d := range r.Diff {
		if !text(d.Field, 1, maxName) || !text(d.Source, 0, maxText) || !text(d.Ours, 0, maxText) {
			return bad("diff")
		}
	}
	for _, g := range r.Grants {
		if !text(g.Permission, 1, maxRef) || len(g.Scope) > maxList {
			return bad("grants")
		}
		for _, s := range g.Scope {
			if !text(s, 1, maxRef) {
				return bad("grants")
			}
		}
	}
	return nil
}
