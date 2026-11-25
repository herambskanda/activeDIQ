package client_test

import (
	"context"
	"testing"

	"github.com/skenzeriq/activediq/internal/directory/client/clienttest"
	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// The fake domain:
//
//	H  naming context head
//	├─ A  ── ua (user)
//	│   └─ A1 ── ua1
//	│       └─ X ── ux
//	└─ B  ── ub
//	      uh (directly under H)
const (
	connUUID = "c0c0c0c0-0000-4000-8000-000000000001"
	gH       = "11111111-0000-4000-8000-000000000001"
	gA       = "11111111-0000-4000-8000-00000000000a"
	gB       = "11111111-0000-4000-8000-00000000000b"
	gA1      = "11111111-0000-4000-8000-00000000000c"
	gX       = "11111111-0000-4000-8000-00000000000d"
)

func user(g, parent, name string) clienttest.Node {
	return clienttest.Node{GUID: g, Parent: parent, User: true, Display: name, Sam: name}
}

func domain() *clienttest.Directory {
	return clienttest.New(
		clienttest.Node{GUID: gH}, clienttest.Node{GUID: gA, Parent: gH}, clienttest.Node{GUID: gB, Parent: gH},
		clienttest.Node{GUID: gA1, Parent: gA}, clienttest.Node{GUID: gX, Parent: gA1},
		user("22222222-0000-4000-8000-00000000000a", gA, "pat.ua"),
		user("22222222-0000-4000-8000-00000000000b", gB, "pat.ub"),
		user("22222222-0000-4000-8000-00000000000c", gA1, "pat.ua1"),
		user("22222222-0000-4000-8000-00000000000d", gX, "pat.ux"),
		user("22222222-0000-4000-8000-00000000000e", gH, "pat.uh"),
	)
}

type conns struct{}

func (conns) Get(context.Context, tenant.ID, connection.ID) (connection.Connection, error) {
	return connection.Connection{ID: connUUID, Kind: connection.KindADForest, State: connection.StateActive, DirectoryIdentity: gH}, nil
}

func oid(t *testing.T, s string) authz.ObjectID {
	t.Helper()
	id, err := authz.ParseObjectID(s)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func termOf(t *testing.T, k authz.TermKind, root string) authz.ScopeTerm {
	return authz.ScopeTerm{Kind: k, Connection: oid(t, connUUID), Root: oid(t, root)}
}

func grant(inc []authz.ScopeTerm, exc ...authz.ScopeTerm) authz.ScopeGrant {
	return authz.ScopeGrant{Include: inc, Exclude: exc}
}
