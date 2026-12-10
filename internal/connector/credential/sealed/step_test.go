package sealed_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/connector/credential/sealed"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/tenant/tenanttest"
)

// Every write refuses the zero Step before touching the database (ADR-0005 rule 2).
func TestWritesRefuseAZeroStep(t *testing.T) {
	var z step.Step
	tenantID := tenanttest.NewID(t)
	ctx, s := context.Background(), &sealed.Store{}
	checks := map[string]func(step.Step) error{
		"CreateEntra":          func(z step.Step) error { _, err := s.CreateEntra(ctx, z, tenantID, sealed.EntraNew{}); return err },
		"CreateConnectorLocal": func(z step.Step) error { return s.CreateConnectorLocal(ctx, z, tenantID, "x") },
		"AttachCertificate":    func(z step.Step) error { _, err := s.AttachCertificate(ctx, z, "x", nil); return err },
		"Activate":             func(z step.Step) error { _, err := s.Activate(ctx, z, "x"); return err },
		"MarkExpiring":         func(z step.Step) error { _, err := s.MarkExpiring(ctx, z, "x", time.Hour); return err },
		"Bind":                 func(z step.Step) error { _, err := s.Bind(ctx, z, "x", "y"); return err },
		"Replace":              func(z step.Step) error { _, err := s.Replace(ctx, z, "x", time.Now()); return err },
		"Revoke":               func(z step.Step) error { _, err := s.Revoke(ctx, z, "x"); return err },
		"Rewrap":               func(z step.Step) error { _, err := s.Rewrap(ctx, z, tenantID, "x"); return err },
	}
	for n, f := range checks {
		if err := f(z); !errors.Is(err, step.ErrZeroStep) {
			t.Errorf("%s with a zero step = %v, want ErrZeroStep", n, err)
		}
	}
}
