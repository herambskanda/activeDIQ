package server

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/skenzeriq/activediq/internal/directory/client"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
)

func TestBuildOperationRefusesWithoutMinter(t *testing.T) {
	reg, _ := operation.NewRegistry()
	_, err := buildOperation(func() bool { return false }, nil, directoryFacts(nil), allowAuthz{}, reg, nil, nil, jobs.NewRegistry(), fixedKeys{})
	if !errors.Is(err, ErrNoMinter) {
		t.Fatalf("err = %v, want ErrNoMinter", err)
	}
}

func TestBuildOperationRefusesWithoutFacts(t *testing.T) {
	reg, _ := operation.NewRegistry()
	_, err := buildOperation(operation.HoldsMinter, nil, nil, allowAuthz{}, reg, nil, nil, jobs.NewRegistry(), fixedKeys{})
	if !errors.Is(err, ErrNoFacts) {
		t.Fatalf("err = %v, want ErrNoFacts", err)
	}
}

// ADR-0005 amendment M2b-F4K P5: the kernel's persisted path needs the job registry and the tenant data key
// source; without either the server does not start (no silent runner that never plans, applies or sweeps).
func TestBuildOperationRefusesWithoutJobsOrKeys(t *testing.T) {
	reg, _ := operation.NewRegistry()
	_, err := buildOperation(operation.HoldsMinter, nil, directoryFacts(nil), allowAuthz{}, reg, nil, nil, nil, fixedKeys{})
	if !errors.Is(err, ErrNoJobs) {
		t.Fatalf("nil jobs: err = %v, want ErrNoJobs", err)
	}
	_, err = buildOperation(operation.HoldsMinter, nil, directoryFacts(nil), allowAuthz{}, reg, nil, nil, jobs.NewRegistry(), nil)
	if !errors.Is(err, ErrNoKeys) {
		t.Fatalf("nil keys: err = %v, want ErrNoKeys", err)
	}
}

func TestRealMinterIsHeld(t *testing.T) {
	if !operation.HoldsMinter() {
		t.Fatal("operation does not hold the minter")
	}
}

// Acceptance 6: the server's facts are the connector-backed reader: a scope target answers without a
// read, a directory target with no connector read fails closed (never empty, never Tier0=true).
func TestDirectoryFactsIsConnectorBacked(t *testing.T) {
	f := directoryFacts(nil)
	got, err := f.Facts(context.Background(), nil, authority.FactsQuery{
		Target: authority.TargetRef{Connection: "c1", GUID: "c1", Class: "tier0_scope"}})
	if err != nil || !got.Exists || got.Tier0 {
		t.Fatalf("scope facts = %+v, %v", got, err)
	}
	_, err = f.Facts(context.Background(), authority.Pins{"nc": "dc1"}, authority.FactsQuery{Target: authority.TargetRef{Connection: "c1", GUID: "o", Class: "user", NC: "nc"}})
	if !errors.Is(err, client.ErrNoReads) {
		t.Fatalf("err = %v, want ErrNoReads", err)
	}
}

// The class and permission the rbac package keys on are the spec's (the inventory module pins its own constants to rbac in its package).
func TestRBACAgreesWithTheDesignationAction(t *testing.T) {
	if rbac.TargetClassTier0Scope != "tier0_scope" || client.TargetClassTier0Scope != "tier0_scope" {
		t.Fatal("tier0_scope class differs between rbac, client and the spec")
	}
	if !slices.Contains(rbac.Tier0ScopePermissions, "inventory.tier0_designation.manage") {
		t.Fatal("rbac does not treat inventory.tier0_designation.manage as a Tier-0 scope permission")
	}
	for _, r := range rbac.BuiltInRoles() {
		if r.Tier == rbac.Tier0 {
			continue
		}
		if slices.Contains(r.Permissions, "inventory.tier0_designation.manage") {
			t.Fatalf("role %q holds the designation permission", r.Name)
		}
	}
}

func TestDirectoryReadsIsNilWithoutAConnectorSource(t *testing.T) {
	r, err := directoryReads(nil, nil)
	if err != nil || r != nil {
		t.Fatalf("%v, %v", r, err)
	}
}

// T-0453: the permission the connections Action asks for is in the built-in tenant-owner role, and
// in no role below it.
func TestTenantOwnerCatalogueGrantsTheReconfirmPermission(t *testing.T) {
	for _, r := range rbac.BuiltInRoles() {
		has := slices.Contains(r.Permissions, "connections.correlation.reconfirm")
		if want := r.Name == rbac.TenantOwnerRole; has != want {
			t.Errorf("role %q holds %s = %v, want %v", r.Name, "connections.correlation.reconfirm", has, want)
		}
	}
}

// The fitness function of M2b: without an Alerter every security alert is silently dropped.
func TestOperationConfigHasAlerter(t *testing.T) {
	cfg := operationConfig(nil, nil, directoryFacts(nil), allowAuthz{}, nil, nil, nil, jobs.NewRegistry(), fixedKeys{})
	if cfg.Alerts == nil {
		t.Fatal("operation.Config.Alerts is nil")
	}
}
