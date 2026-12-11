package server

// The connection routes' permissions against the real authorizer (M2a-F3 S3). A stub authorizer
// passes a target class rbac does not know as a store row; the composed server refuses it.

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/directory"
	"github.com/skenzeriq/activediq/internal/directory/attr/secretattr"
	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/platform/apihost"
	"github.com/skenzeriq/activediq/internal/platform/capability"
	"github.com/skenzeriq/activediq/internal/platform/fleet/fleetsql"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/store/owners"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

type anyRefs struct{}

func (anyRefs) BindCredential(context.Context, step.Step, connection.ID, connection.CredentialID, bool) error {
	return nil
}

func TestConnectionActionsAuthorisedByRealAuthorizer(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()
		e := newGrantEnv(t, s, nil)
		contrib, _, err := bootReport(ctx, capability.NewSet(capability.DirectoryAD), directory.Services{Connection: e.reg, Credentials: anyRefs{}}, owners.Lookup)
		if err != nil {
			t.Fatal(err)
		}
		cat := permissionCatalogue(contrib)
		if err := registerScopeClasses(contrib, cat); err != nil {
			t.Fatal(err)
		}
		az, err := rbacAuthorizer(e.db, rootFacts{})
		if err != nil {
			t.Fatal(err)
		}
		// Chain step 12 of the host, for every permission the connection routes declare.
		for _, p := range []string{"connections.read", "connections.manage", "connections.verify", fleetsql.PermissionIssue} {
			for who, want := range map[string]bool{e.owner: true, e.other: false} {
				got, err := consoleAuthz{az, cat}.Allow(ctx, apihost.Principal{ID: who, Tenant: e.ten.String(), Kind: apihost.KindSession}, p, "tenant")
				if err != nil || got != want {
					t.Fatalf("%s for %s: %v (%v), want %v", p, who, got, err, want)
				}
			}
		}

		// The runner's Plan and Apply checks, for the Store Actions behind them.
		const create, issue = operation.ActionID("connections.connection.create"), operation.ActionID("connections.connector_token.issue")
		var acts []operation.Action
		for _, id := range []operation.ActionID{create, issue} {
			i := slices.IndexFunc(contrib.Actions(), func(a operation.Action) bool { return a.Describe().ID == id })
			if i < 0 {
				t.Fatalf("%s is not registered", id)
			}
			acts = append(acts, contrib.Actions()[i])
		}
		areg, err := operation.NewRegistry(acts...)
		if err != nil {
			t.Fatal(err)
		}
		runner, err := operation.NewRunner(operation.Config{SecretAttr: secretattr.IsStatic, DB: e.db, Audit: e.sink, PlatformAudit: e.sink, Authz: az, Registry: areg})
		if err != nil {
			t.Fatal(err)
		}
		created, _ := json.Marshal(map[string]any{"connection_id": "7d5f9c1e-2a4b-4c8d-9e0f-1a2b3c4d5e6f", "kind": "ad_forest",
			"display_name": "second", "transport": "ldaps", "credential_id": string(e.conn.CredentialID), "generate": false})
		const rowID = "9f7b1e30-4c6d-4e0f-902b-3c4d5e6f7081"
		token, _ := json.Marshal(map[string]string{"connection_id": string(e.conn.ID), "component_id": "8e6a0d2f-3b5c-4d9e-8f1a-2b3c4d5e6f70",
			"enrollment_ref": rowID, "token_sha256": hex.EncodeToString([]byte(strings.Repeat("k", 32)))})
		for n, c := range []struct {
			action operation.ActionID
			input  []byte
		}{{create, created}, {issue, token}} {
			run := func(who string) error {
				_, err := runner.RunStore(ctx, operation.Request{Tenant: e.ten, Actor: person(who), Action: c.action, Input: c.input,
					Operation: step.OperationID([]string{"a1a1a1a1-0000-4000-8000-000000000001", "a1a1a1a1-0000-4000-8000-000000000002"}[n]), FreshStepUp: true})
				return err
			}
			if err := run(e.other); !errors.Is(err, operation.ErrDenied) {
				t.Fatalf("%s by a non-owner: %v", c.action, err)
			}
			if err := run(e.owner); err != nil {
				t.Fatalf("%s by the tenant owner: %v", c.action, err)
			}
		}
	})
}
