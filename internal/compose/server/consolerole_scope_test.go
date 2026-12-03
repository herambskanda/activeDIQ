package server

import (
	"context"
	"encoding/base32"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/secret"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

// DIQ_T2530_UNMASKED makes scope_init_test.go's init() skip, so the process starts with the empty
// scope-class registry `account init-local` has (T-2530). The name is a literal at each use because the
// ADR-0002 profiles check only accepts constant names it can resolve in the same file.

// T-2530: `account init-local` does not run the boot-time registerScopeClasses; an unregistered permission
// is platform-only and CreateRole refused the console role (ErrInvalidGrant), leaving a half-created
// account. The package's test init() registers those permissions, which would hide the gap, so the real
// check re-executes this test binary without that init.
func TestInitLocalAccountHoldsConsoleRolesWithoutBootRegistration(t *testing.T) {
	if os.Getenv("DIQ_T2530_UNMASKED") == "" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestInitLocalAccountHoldsConsoleRolesWithoutBootRegistration$", "-test.v")
		cmd.Env = append(os.Environ(), "DIQ_T2530_UNMASKED=1")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("unmasked child failed: %v\n%s", err, out)
		}
		if strings.Contains(string(out), "--- SKIP") {
			t.Skip("no database available:\n" + string(out))
		}
		return
	}
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()
		db, ten, ks := hardeningDB(t, s, 0)
		deps := localAccountDeps{DB: db, Sink: nopSink{}, Keys: ks.KeySource()}
		la, err := createLocalAccount(ctx, deps, LocalAccountSpec{Username: "x", Password: secret.FromBytes([]byte(signInPassword))})
		if err != nil {
			t.Fatalf("createLocalAccount: %v", err)
		}
		var seedText string
		la.Seed.Expose(func(b []byte) { seedText = string(b) })
		seed, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(seedText))
		if err != nil {
			t.Fatal(err)
		}
		if err := confirmTOTP(ctx, deps, la, totpCode(seed, time.Now())); err != nil {
			t.Fatal(err)
		}
		for _, r := range consoleRoles {
			var n int
			err := db.WithTenant(ctx, ten, func(ctx context.Context, tx store.Tx) error {
				return tx.QueryRow(ctx, `SELECT count(*) FROM public.authz_assignments WHERE account_id = $1::uuid AND role_id = $2::uuid`, la.ID, roleID(r.Name, ten)).Scan(&n)
			})
			if err != nil || n == 0 {
				t.Errorf("account does not hold %s (assignments %d, err %v)", r.Name, n, err)
			}
		}
	})
}
