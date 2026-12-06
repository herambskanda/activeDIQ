package credential_test

import (
	"context"
	"errors"
	"testing"

	"github.com/skenzeriq/activediq/internal/connector/credential"
	"github.com/skenzeriq/activediq/internal/connector/credential/credentialtest"
	"github.com/skenzeriq/activediq/internal/connector/graph/graphtest"
	authctx "github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

type liar struct{ m credential.Entra }

func (l liar) Entra(context.Context, tenant.ID, credential.ID) (credential.Entra, error) {
	return l.m, nil
}

func TestResolverRefusals(t *testing.T) {
	a, b := tenant.New(), tenant.New()
	cred := graphtest.NewCredential(t)
	src := &credentialtest.Source{}
	src.Put("c1", credential.Entra{Tenant: a, EntraTID: "aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa", ClientID: "aaaaaaaa-2222-4222-8222-aaaaaaaaaaaa", Cert: cred.Cert, Key: cred.Key})
	r := credential.Resolver{Source: src}

	if _, err := r.Config(context.Background(), "c1"); !errors.Is(err, credential.ErrNoTenant) {
		t.Fatalf("no tenant: %v", err)
	}
	if _, err := r.Config(authctx.WithTenant(context.Background(), b.String()), "c1"); !errors.Is(err, credential.ErrNotFound) {
		t.Fatalf("other tenant's id must look missing: %v", err)
	}
	cfg, err := r.Config(authctx.WithTenant(context.Background(), a.String()), "c1")
	if err != nil || cfg.Credential.Cert != cred.Cert || cfg.ClientID != "aaaaaaaa-2222-4222-8222-aaaaaaaaaaaa" {
		t.Fatalf("own credential: %+v, %v", cfg, err)
	}
	// A source that hands back another tenant's material is refused.
	bad := credential.Resolver{Source: liar{credential.Entra{Tenant: b, Cert: cred.Cert, Key: cred.Key}}}
	if _, err := bad.Config(authctx.WithTenant(context.Background(), a.String()), "c1"); !errors.Is(err, credential.ErrMismatch) {
		t.Fatalf("mismatch: %v", err)
	}
	if s := (credential.Entra{Key: cred.Key}).String(); s != "credential.Entra{redacted}" {
		t.Fatal(s)
	}
}
