package wire

import (
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"regexp"
	"unicode/utf8"
)

// Hello is the parser's first frame.
type Hello struct {
	Version int `json:"version"`
}

// Job tells the parser what it is about to read. It carries no tenant, job or file name.
type Job struct {
	Version int    `json:"version"`
	Kind    string `json:"kind"`
}

// Done ends a successful parse. Records is the number of Record frames sent.
type Done struct {
	Records int `json:"records"`
}

// Failure is a parser's typed refusal of a file. Code is from a closed vocabulary and never content.
type Failure struct {
	Code string `json:"code"`
}

// CodeFormatNotSupported is the Failure of a kind the parser binary has no parser for.
const CodeFormatNotSupported = "format_not_supported"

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
