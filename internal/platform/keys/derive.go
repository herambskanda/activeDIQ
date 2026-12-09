package keys

import (
	"crypto/hkdf"
	"crypto/sha256"
	"strconv"

	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// MaxDerived is the longest key Derive returns.
const MaxDerived = 64

// Derive returns n bytes (32 to MaxDerived) of subkey material from the DEK by HKDF-SHA256 (RFC 5869). The
// tenant and the DEK version are bound into the info, with a purpose label, so a subkey of one tenant,
// version or purpose is unrelated to every other. The DEK's wrapped form is in the database and its
// KEK is not, so a subkey is recoverable only with the KEK provider (TM-D7). The caller zeroes the result
// when it is done and never persists it.
func (d DEK) Derive(t tenant.ID, purpose string, n int) ([]byte, error) {
	if t.IsZero() || d.Version == 0 || purpose == "" || len(purpose) > maxComponent || n < DEKSize || n > MaxDerived {
		return nil, newErr(InvalidContext)
	}
	var out []byte
	var err error
	d.key.Expose(func(b []byte) {
		if len(b) != DEKSize {
			err = newErr(InvalidKey)
			return
		}
		out, err = hkdf.Key(sha256.New, b, nil, deriveInfo(t, purpose, d.Version), n)
	})
	if err != nil {
		clear(out)
		return nil, newErr(InvalidKey)
	}
	return out, nil
}

// SubjectKeyPurpose is the Derive purpose label of the tenant's operation Subject key (ADR-0005 A4).
const SubjectKeyPurpose = "subject-key"

// SubjectKey returns the tenant's 32-byte key for step.SubjectOfKey: Derive under SubjectKeyPurpose.
// It is derived from the tenant's active DEK version. A DEK rotation re-keys: the same input then gives a
// different req: Subject, so a re-plan after rotation changes the plan hash and approvals lapse (fail
// closed). Callers never recompute a persisted Subject to compare against it. The caller zeroes the key
// after use and never persists it.
func (d DEK) SubjectKey(t tenant.ID) ([]byte, error) { return d.Derive(t, SubjectKeyPurpose, DEKSize) }

func deriveInfo(t tenant.ID, purpose string, version uint32) string {
	return "activediq/derive/v1|" + t.String() + "|" + purpose + "|v" + strconv.FormatUint(uint64(version), 10)
}
