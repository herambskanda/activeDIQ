package ad

import "errors"

// Code is a stable, value-free error code. Errors never carry credentials, DNs or filter text.
type Code string

const (
	CodeInvalidArgument     Code = "INVALID_ARGUMENT"
	CodeFilterRejected      Code = "FILTER_REJECTED"
	CodeSecretAttribute     Code = "SECRET_ATTRIBUTE"
	CodeAttributeNotAllowed Code = "ATTRIBUTE_NOT_ALLOWED"
	CodeUnreachable         Code = "DC_UNREACHABLE"
	CodeBindFailed          Code = "BIND_FAILED"
	CodeObjectNotFound      Code = "OBJECT_NOT_FOUND"
	CodeInsufficientRights  Code = "INSUFFICIENT_RIGHTS"
	CodeUnexpectedReferral  Code = "UNEXPECTED_REFERRAL"
	CodeGlobalCatalog       Code = "GLOBAL_CATALOG_NOT_ALLOWED"
	CodeDelegationRootGone  Code = "DELEGATION_ROOT_GONE"
	CodeControlNotAllowed   Code = "CONTROL_NOT_ALLOWED"
	CodeSecretNotSet        Code = "SECRET_NOT_SET"
	CodeProtocol            Code = "PROTOCOL_ERROR"
	CodeCanceled            Code = "CANCELED"
	// CodeCookieRejected: the DC refused the DirSync cookie it was sent (protocolError or
	// unsupportedCriticalExtension on a request that carried one). Classified on the result code.
	CodeCookieRejected Code = "COOKIE_REJECTED"
	CodeEntryExists    Code = "ENTRY_EXISTS"   // an object already has that name (entryAlreadyExists)
	CodeNotLeaf        Code = "NOT_LEAF"       // notAllowedOnNonLeaf
	CodeConflict       Code = "WRITE_CONFLICT" // noSuchAttribute / attributeOrValueExists: a compare-and-set lost
	CodeConstraint     Code = "CONSTRAINT"     // constraint, schema or policy violation the DC refused
	CodePasswordPolicy Code = "PASSWORD_POLICY"
	CodeInsecure       Code = "TRANSPORT_SECURITY"
	CodeStaleValue     Code = "STALE_VALUE"
)

// Error is the package's error type.
type Error struct {
	Code   Code
	Detail string // fixed text, e.g. a rule id or an LDAP result code number; never a value
	cause  error
	result int // LDAP result code of a failed search, 0 when not known (never text)
	// refused: the DC answered the password bind with invalid credentials.
	refused bool
	// unclassified: a KDC KRB-ERROR whose code is not in the closed table (kerberos.go).
	unclassified bool
}

func (e *Error) Error() string {
	if e.Detail == "" {
		return "ad: " + string(e.Code)
	}
	return "ad: " + string(e.Code) + ": " + e.Detail
}

// Unwrap exposes the cause for errors.Is/As; the cause is never printed by Error.
func (e *Error) Unwrap() error { return e.cause }

func fail(c Code, detail string, cause error) error {
	return &Error{Code: c, Detail: detail, cause: cause}
}

// CodeOf returns the Code of err, or "" when it is not an *Error.
func CodeOf(err error) Code {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

// CredentialRefused reports that the DC refused the password of a bind, as opposed to a bind that
// failed because the DC was unreachable or not ready. Binding again with the same credential counts
// towards account lockout. For a keytab bind it is true when the KDC answered with a KRB-ERROR in the
// refused table of kerberos.go (unknown principal, revoked or expired account, wrong key, and so on).
func CredentialRefused(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.refused
}

// NewError returns the package error for a code, for adapters and test doubles of the directory
// seams that consumers define over Session.
func NewError(c Code) error { return fail(c, "", nil) }

// CredentialUnclassified reports that the KDC answered a keytab bind with a KRB-ERROR whose code is in
// neither the refused nor the transient table (kerberos.go), as opposed to a network failure or a
// bind that never reached the KDC, which carry no KDC code. The caller backs off and counts it; it
// does not treat it as a refusal on the first occurrence.
func CredentialUnclassified(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.unclassified
}
