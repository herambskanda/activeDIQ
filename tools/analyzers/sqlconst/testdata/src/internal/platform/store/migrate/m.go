package migrate

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

type script struct{ text string }

type file struct {
	name  string
	body  script
	after []script
}

type other struct{ text string }

// apply is a listed migration applier (policy.MigrationAppliers): it may run a script's text, and only that.
func apply(ctx context.Context, p *pgxpool.Pool, f file) error {
	if _, err := p.Exec(ctx, f.body.text); err != nil {
		return err
	}
	if _, err := p.Exec(ctx, "UPDATE t SET n = '"+f.name+"'"); err != nil { // want `not a constant`
		return err
	}
	_, err := p.Exec(ctx, f.body.text+f.name) // want `not a constant`
	return err
}

// runAfter is the other listed applier.
func runAfter(ctx context.Context, p *pgxpool.Pool, f file, o other) error {
	for _, s := range f.after {
		if _, err := p.Exec(ctx, s.text); err != nil {
			return err
		}
	}
	_, err := p.Exec(ctx, o.text) // want `not a constant`
	return err
}

// Any other function in the package is judged like the rest of the product, a script's text included.
func elsewhere(ctx context.Context, p *pgxpool.Pool, f file) error {
	_, err := p.Exec(ctx, f.body.text) // want `not a constant`
	return err
}
