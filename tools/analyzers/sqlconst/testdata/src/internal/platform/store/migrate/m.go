package migrate

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

// apply is the listed migration applier (policy.MigrationAppliers): it runs embedded migration text.
func apply(ctx context.Context, p *pgxpool.Pool, text string) error {
	_, err := p.Exec(ctx, text)
	return err
}

// Any other function in the package is judged like the rest of the product.
func other(ctx context.Context, p *pgxpool.Pool, text string) error {
	_, err := p.Exec(ctx, text) // want `not a constant`
	return err
}
