// Package credentialtest is an in-memory credential.Source for tests. Fixtures live only in tests.
package credentialtest

import (
	"context"
	"sync"

	"github.com/skenzeriq/activediq/internal/connector/credential"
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
