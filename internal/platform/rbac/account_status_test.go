package rbac

import (
	"context"
	"errors"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

type statusFake struct {
	active bool
	err    error
}

func (s statusFake) Active(context.Context, tenant.ID, string) (bool, error) { return s.active, s.err }

// A grant that would allow the action is refused unless the account is known to be active.
func TestAuthorizeNeedsAnActiveAccount(t *testing.T) {
	grant := Assignment{ID: "a1", Permissions: []authz.Permission{manage}, Roots: []Root{{Kind: Tier0Scope, Connection: conn, GUID: conn}}}
	broken := errors.New("status store down")
	for name, c := range map[string]struct {
		opts []Option
		want error // nil: allowed
	}{
		"active":     {[]Option{WithAccountStatus(statusFake{active: true})}, nil},
		"inactive":   {[]Option{WithAccountStatus(statusFake{})}, ErrDenied},
		"read error": {[]Option{WithAccountStatus(statusFake{active: true, err: broken})}, broken},
		"unwired":    {nil, ErrDenied},
	} {
		a, err := New(fakeSrc{as: []Assignment{grant}}, c.opts...)
		if err != nil {
			t.Fatal(err)
		}
		err = a.Authorize(ctxT(), human(acct), manage, scopeTarget, authority.Facts{Exists: true})
		if !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", name, err, c.want)
		}
	}
}
