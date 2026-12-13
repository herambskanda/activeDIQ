package step

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"regexp"
	"strings"
)

// ErrSubject is returned for any Subject or SubjectUse input that is not in the accepted shape. It never
// echoes the input: a request key is an opaque module id and a refusal must not copy it into a log.
var ErrSubject = errors.New("step: invalid subject")

const (
	// subjectHMACLabel is the versioned domain label at the head of the HMAC input (ADR-0005 A4).
	subjectHMACLabel = "adq-subject/1"
	// minSubjectKey is the shortest tenant subject key SubjectOfKey accepts, the size of the HMAC-SHA-256 key.
	minSubjectKey = 32
	// maxSubjectInput bounds an operation input key.
	maxSubjectInput = 1024

	uuidPat = `[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`
)

var (
	dirSubjectRe = regexp.MustCompile(`^dir:` + uuidPat + `:` + uuidPat + `$`)
	reqSubjectRe = regexp.MustCompile(`^req:[0-9a-f]{64}$`)
	uuidRe       = regexp.MustCompile(`^` + uuidPat + `$`)
	attrRe       = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]{0,63}$`)
)

// Subject is the person, account or request one set of steps is about (ADR-0005 A4). It is comparable,
// its text is private, and the only ways to make a non-zero one are the two constructors and
// UnmarshalText, each of which accepts only `dir:<uuid>:<uuid>` or `req:<64 hex>`. The zero Subject
// means "the item is its own group of one".
type Subject struct{ text string }

// SubjectOfObject returns the Subject of an existing directory object: dir:<connection>:<objectGUID>.
// The text is the format of personal.DirSubject (internal/platform/personal imports this package, so it
// cannot be called from here; personal's tests pin that the two agree).
func SubjectOfObject(connection, objectGUID string) (Subject, error) {
	if !uuidRe.MatchString(connection) || !uuidRe.MatchString(objectGUID) {
		return Subject{}, ErrSubject
	}
	return Subject{text: "dir:" + connection + ":" + objectGUID}, nil
}

// SubjectOfKey returns the request-scoped Subject for an operation input key: req:<hex HMAC-SHA-256>
// over "adq-subject/1" || length || input, keyed with the tenant's subject key (keys.DEK.SubjectKey).
// The result is deterministic, so a re-plan of the same input gives the same Subject under the same tenant
// subject key (a DEK rotation re-keys, see keys.DEK.SubjectKey), and it cannot be reversed by enumerating
// inputs without the key. An all-zero key is refused. tenantKey is not retained.
func SubjectOfKey(tenantKey []byte, input string) (Subject, error) {
	if len(tenantKey) < minSubjectKey || input == "" || len(input) > maxSubjectInput {
		return Subject{}, ErrSubject
	}
	if bytes.Equal(tenantKey, make([]byte, len(tenantKey))) {
		return Subject{}, ErrSubject
	}
	m := hmac.New(sha256.New, tenantKey)
	m.Write([]byte(subjectHMACLabel))
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(len(input)))
	m.Write(n[:])
	m.Write([]byte(input))
	return Subject{text: "req:" + hex.EncodeToString(m.Sum(nil))}, nil
}

// IsZero reports whether s is the zero Subject.
func (s Subject) IsZero() bool { return s.text == "" }

// String returns the canonical text, empty for the zero Subject.
func (s Subject) String() string { return s.text }

// MarshalText encodes the Subject. json/v2 would encode a struct with only unexported fields as {},
// which would drop it from the plan hash, so the text form is the encoding.
func (s Subject) MarshalText() ([]byte, error) { return []byte(s.text), nil }

// UnmarshalText accepts only dir:<uuid>:<uuid> or req:<64 hex>, lower case. Empty input is refused: a
// zero Subject is encoded by omission (omitzero), never as an empty string.
func (s *Subject) UnmarshalText(b []byte) error {
	t := string(b)
	if !dirSubjectRe.MatchString(t) && !reqSubjectRe.MatchString(t) {
		*s = Subject{}
		return ErrSubject
	}
	*s = Subject{text: t}
	return nil
}

// SubjectUse says how a step takes its target or value from its Subject's bound object (ADR-0005 A4):
// "target" (the step acts on the Subject's own object) or "value:<attribute>" (the bound GUID is the
// only value of that attribute). The zero SubjectUse means the step does not use a Subject binding.
type SubjectUse struct{ kind, attr string }

// UseTarget is the SubjectUse "target".
func UseTarget() SubjectUse { return SubjectUse{kind: "target"} }

// UseValue is the SubjectUse "value:<attribute>"; the attribute is an LDAP attribute name.
func UseValue(attribute string) (SubjectUse, error) {
	if !attrRe.MatchString(attribute) {
		return SubjectUse{}, ErrSubject
	}
	return SubjectUse{kind: "value", attr: attribute}, nil
}

// IsZero reports whether u is the zero SubjectUse.
func (u SubjectUse) IsZero() bool { return u.kind == "" }

// IsTarget reports whether u is "target".
func (u SubjectUse) IsTarget() bool { return u.kind == "target" }

// Attribute returns the attribute of a "value:<attribute>" use, and false for any other.
func (u SubjectUse) Attribute() (string, bool) { return u.attr, u.kind == "value" }

// String returns the canonical text.
func (u SubjectUse) String() string {
	if u.kind == "value" {
		return "value:" + u.attr
	}
	return u.kind
}

// MarshalText encodes the use as its canonical text.
func (u SubjectUse) MarshalText() ([]byte, error) { return []byte(u.String()), nil }

// UnmarshalText accepts only "target" or "value:<attribute>".
func (u *SubjectUse) UnmarshalText(b []byte) error {
	t := string(b)
	if t == "target" {
		*u = UseTarget()
		return nil
	}
	if a, ok := strings.CutPrefix(t, "value:"); ok {
		v, err := UseValue(a)
		if err != nil {
			*u = SubjectUse{}
			return err
		}
		*u = v
		return nil
	}
	*u = SubjectUse{}
	return ErrSubject
}
