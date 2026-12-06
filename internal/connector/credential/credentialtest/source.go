// Package credentialtest is an in-memory credential.Source for tests. Fixtures live only in tests.
package credentialtest

import (
	"context"
	"sync"

	"github.com/skenzeriq/activediq/internal/connector/credential"
	"github.com/skenzeriq/activediq/internal/connector/graph"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

type key struct {
	t  tenant.ID
	id credential.ID
}

// Source holds credentials per (tenant, id) and honours the Source contract: a row of another tenant
// is not found.
type Source struct {
	mu sync.Mutex
	m  map[key]credential.Entra
}

// Put stores m under its own tenant.
func (s *Source) Put(id credential.ID, m credential.Entra) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[key]credential.Entra{}
	}
	s.m[key{m.Tenant, id}] = m
}

// Entra implements credential.Source.
func (s *Source) Entra(_ context.Context, tid tenant.ID, id credential.ID) (credential.Entra, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.m[key{tid, id}]
	if !ok {
		return credential.Entra{}, credential.ErrNotFound
	}
	return m, nil
}

// rowID is the DM-11 row every test tenant's Entra application is stored under.
const rowID credential.ID = "entra-cert"

// GraphFor returns what a job of a tenant calls to get its Graph client: the product
// credential.Resolver over a Source holding one Entra row per tenant, built from each tenant's fake
// Graph configuration (tenant and application ids, certificate and key). Only the fake's endpoint and
// trust are taken from the configuration as transport; every identity field comes from the Source.
// It exists so that tests outside internal/connector can drive the product resolver without naming a
// credential type (ADR-0002 P3, FF-SP2).
func GraphFor(apps map[tenant.ID]graph.Config) func(context.Context) (*graph.Client, error) {
	src := &Source{}
	for tid, c := range apps {
		src.Put(rowID, credential.Entra{Tenant: tid, EntraTID: c.TenantID, ClientID: c.ClientID, Cert: c.Credential.Cert, Key: c.Credential.Key})
	}
	res := credential.Resolver{Source: src, Transport: func(tid tenant.ID) graph.Config {
		c := apps[tid]
		c.TenantID, c.ClientID, c.Credential = "", "", graph.Credential{}
		return c
	}}
	return func(ctx context.Context) (*graph.Client, error) { return res.Graph(ctx, rowID) }
}
