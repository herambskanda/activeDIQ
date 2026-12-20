package workflow

import (
	"context"
	"testing"

	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/directory/inventory/invtest"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/authz/authztest"
	dbstore "github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

// The container of a create is the planned parent's stored DN, for an OU and for a plain container, and only
// inside the viewer's read scope.
func TestContainerNamesFollowTheReadScope(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := invtest.Setup(t, s)
		unit := invtest.OUObs(invtest.OU, "People", invtest.Dom, invtest.Dom)
		plain := inventory.Observation{Object: inventory.GUID(invtest.Sys), NC: inventory.GUID(invtest.Dom), Kind: inventory.KindContainer,
			Class: "container", State: inventory.ObjLive, Parent: inventory.GUID(invtest.Dom),
			Ancestry: []inventory.GUID{inventory.GUID(invtest.Dom)}, DN: "CN=Users,DC=example,DC=test", RDN: "CN=Users"}
		head := inventory.Observation{Object: inventory.GUID(invtest.Dom), NC: inventory.GUID(invtest.Dom), Kind: inventory.KindOther,
			Class: "domainDNS", State: inventory.ObjLive}
		if _, err := e.Populate(t, e.AdA, invtest.Base, head, unit, plain); err != nil {
			t.Fatal(err)
		}
		ou := containerRef{connection: string(e.AdA), object: invtest.OU}
		cn := containerRef{connection: string(e.AdA), object: invtest.Sys}
		gone := containerRef{connection: string(e.AdA), object: invtest.GUID(0x9, 9)}
		read := func(root string) map[containerRef]string {
			scope := authztest.ReadScope(authz.ScopeGrant{Include: []authz.ScopeTerm{{Kind: authz.TermSubtree,
				Connection: invtest.RPID(string(e.AdA)), Root: invtest.RPID(root)}}})
			var out map[containerRef]string
			if err := e.Tx(t, e.A, func(ctx context.Context, tx dbstore.Tx) (err error) {
				out, err = containerNames(ctx, tx, e.A, scope, []containerRef{ou, cn, gone})
				return err
			}); err != nil {
				t.Fatal(err)
			}
			return out
		}
		all := read(invtest.Dom)
		if len(all) != 2 || all[ou] != "OU=People,DC=example,DC=test" || all[cn] != "CN=Users,DC=example,DC=test" {
			t.Errorf("domain scope: %v", all)
		}
		if narrow := read(invtest.OU); narrow[cn] != "" {
			t.Errorf("a parent outside the scope is named: %v", narrow)
		}
	})
}
