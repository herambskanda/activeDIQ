//line x_test.go:1
package lined

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

// A non-test file that renames itself with a //line directive is still judged: util.IsTestFile
// looks at the real file name, so the gate does not skip it (T-1423).
func f(ctx context.Context, p *pgxpool.Pool, sql string) {
	p.Exec(ctx, sql) // want `not a constant`
}
