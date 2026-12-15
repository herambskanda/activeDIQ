package labadmin

import (
	"context"

	"github.com/go-ldap/ldap/v3"

	"github.com/skenzeriq/activediq/internal/directory/ldapfilter"
)

// SearchDNs returns the DNs of the entries below base that match a rendered filter. Taking
// ldapfilter.FilterString means the filter was built by the safe builder. It satisfies the Directory
// port of lab/e2e/poc1ldap.
func (a *Admin) SearchDNs(_ context.Context, base string, filter ldapfilter.FilterString) ([]string, error) {
	r, err := a.conn.SearchWithPaging(ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		filter.String(), []string{"distinguishedName"}, nil), 500)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(r.Entries))
	for _, e := range r.Entries {
		out = append(out, e.DN)
	}
	return out, nil
}

// DeleteDN removes the object at dn and returns the error instead of failing the test.
func (a *Admin) DeleteDN(_ context.Context, dn string) error {
	return a.conn.Del(ldap.NewDelRequest(dn, nil))
}
