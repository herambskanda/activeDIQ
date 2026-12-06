package write

import (
	"errors"
	"strings"

	"github.com/skenzeriq/activediq/internal/directory/ldapfilter"
)

// ErrAttributeNotAllowed is CheckAttribute's refusal; the wire code is ATTRIBUTE_NOT_ALLOWED.
var ErrAttributeNotAllowed = errors.New("write: attribute not allowed")

// AttrSchema is what CheckAttribute needs from the session's schema snapshot.
type AttrSchema interface {
	// EditableAttr resolves an ldapDisplayName (case-insensitively) or a numericoid to the canonical
	// ldapDisplayName and its syntax; an error when the schema does not list it as editable.
	EditableAttr(name string) (string, ldapfilter.Syntax, error)
	// AttrOID is the schema attributeID of a resolved ldapDisplayName ("" if unknown).
	AttrOID(name string) string
}

// AllowedAttr is an attribute name that passed the §8.10.4 deny-list. It has no exported constructor
// and the zero value names nothing, so a WriteOp body, which takes AllowedAttr and never a string,
// cannot be handed a name that CheckAttribute did not clear (the Authorised pattern; connector-contract
// §5.9.2 T2(b), TS2(e)).
type AllowedAttr struct {
	name string
	syn  ldapfilter.Syntax
}

// Name is the canonical ldapDisplayName.
func (a AllowedAttr) Name() string { return a.name }

// Syntax is the schema syntax the name resolved to (SynString for product-written constants).
func (a AllowedAttr) Syntax() ldapfilter.Syntax { return a.syn }

// IsZero reports a token that names nothing.
func (a AllowedAttr) IsZero() bool { return a.name == "" }

// CheckAttribute is the only entry point to the deny-list. It refuses any option (";binary",
// ";range=0-9"), the name as given and the schema-resolved name against the deny-list, and the
// resolved attributeID OID, so a schema that renames an OID, a numericoid, another case, and a name
// the schema does not list are all ErrAttributeNotAllowed. Everything is decided from desc and the
// schema snapshot, with no directory call.
func CheckAttribute(desc string, schema AttrSchema) (AllowedAttr, error) {
	if schema == nil {
		return AllowedAttr{}, ErrAttributeNotAllowed
	}
	base, opts := attrBase(desc)
	if opts || isDenied(base) {
		return AllowedAttr{}, ErrAttributeNotAllowed
	}
	name, syn, err := schema.EditableAttr(base)
	if err != nil || name == "" || isDenied(name) || isDenied(schema.AttrOID(name)) {
		return AllowedAttr{}, ErrAttributeNotAllowed
	}
	return AllowedAttr{name: name, syn: syn}, nil
}

func (a AllowedAttr) equalFold(s string) bool { return strings.EqualFold(a.name, s) }
