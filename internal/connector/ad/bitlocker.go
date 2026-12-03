package ad

import (
	"context"
	"regexp"
	"strings"

	"github.com/skenzeriq/activediq/internal/directory/dn"
	"github.com/skenzeriq/activediq/internal/directory/ldapfilter"
)

// BitLocker key IDs (ADR-0011 rule 9, T-1931).
//
// The key ID is the first 8 hex characters of the recovery GUID, which is the GUID in the CN of an
// msFVE-RecoveryInformation child of the computer: CN=<timestamp>{<GUID>}. Only that cn is requested. The
// recovery password, the key package and every other attribute of the child are never named, never
// matched in a filter and never read here (secretattr lists them as secrets, and checkAttrs refuses them).
//
// The rights this needs are List Contents on the computer and Read Property on cn of the children, and no
// control access: msFVE-RecoveryPassword is confidential (searchFlags 0x80), so the connector identity must
// not hold CONTROL_ACCESS on it. A child the identity cannot read is absent from the result, not an error,
// so an empty answer means "none visible", never "none escrowed" (ad-expert, T-1931).

var recoveryCN = regexp.MustCompile(`\{([0-9A-Fa-f]{8})-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$`)

// BitLockerKeyID returns the lower-case 8-hex key ID of an msFVE-RecoveryInformation child CN, and whether
// the CN has the expected shape. The timestamp part is ignored.
func BitLockerKeyID(cn string) (string, bool) {
	m := recoveryCN.FindStringSubmatch(strings.TrimSpace(cn))
	if m == nil {
		return "", false
	}
	return strings.ToLower(m[1]), true
}

// BitLockerKeyIDs returns the key IDs (lower case, de-duplicated, first-seen order) of the recovery
// information children of one computer. It is a paged one-level search for cn only. A child whose CN does
// not have the shape is skipped.
func (s *Session) BitLockerKeyIDs(ctx context.Context, computer dn.ObjectRef) ([]string, error) {
	sc := DefaultSchema()
	oc, err := ldapfilter.ParseAttrName("objectClass", sc)
	if err != nil {
		return nil, fail(CodeInvalidArgument, "schema allowlist", nil)
	}
	var ids []string
	seen := map[string]bool{}
	err = s.Search(ctx, SearchRequest{
		Base:       computer,
		Scope:      ScopeOneLevel,
		Filter:     ldapfilter.Eq(oc, ldapfilter.String("msFVE-RecoveryInformation")),
		Attributes: []string{"cn"},
	}, func(e *Entry) error {
		for _, cn := range e.Strings("cn") {
			if id, ok := BitLockerKeyID(cn); ok && !seen[id] {
				seen[id] = true
				ids = append(ids, id)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return ids, nil
}
