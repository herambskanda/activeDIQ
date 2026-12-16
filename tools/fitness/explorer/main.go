// Command explorer is the fitness-explorer job: AD Explorer (ADM-004), spec ad-explorer-read-api.md section
// 10, rules EX1 to EX10, with the mechanical definitions of ADR-0011 amendment E3.
//
//	EX1   one caller of CompileTree, one scope renderer, no tree SQL in Explorer code, a port that cannot
//	      carry an ancestry (static, typed)
//	EX3   no dn property and no non-uuid path identifier in the contract (static, plus bound tests)
//	EX9   Explorer files import no directory client, connector or LDAP package (static)
//	EX2, EX4-EX8, EX10  behaviour, as bound tests on PostgreSQL 16 and 18
//
// A bound test that has not landed is printed as pending on every run, which is not a pass. "modules/explorer"
// of the spec is internal/modules/explorer and the explorer*.go files of internal/modules/directory, where
// the handlers were built.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
)

func main() {
	root := flag.String("root", ".", "repository root (the directory holding go.mod)")
	staticOnly := flag.Bool("static-only", false, "skip the bound tests")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	// The inventory tests run on the newest PostgreSQL only unless versions are named: the gate needs both.
	_ = os.Setenv("ACTIVEDIQ_TEST_PG_VERSIONS", "16,18")

	r, err := Run(ctx, Options{Root: *root, StaticOnly: *staticOnly})
	if err != nil {
		fmt.Fprintln(os.Stderr, "fitness-explorer:", err)
		os.Exit(2)
	}
	for _, p := range r.Pending {
		fmt.Printf("  pending   %s (not a pass)\n", p)
	}
	for _, p := range r.Ran {
		fmt.Printf("  checked   %s\n", p)
	}
	if len(r.Violations) == 0 {
		fmt.Println("fitness-explorer: ok (pending parts are not a pass)")
		return
	}
	for _, v := range r.Violations {
		fmt.Fprintln(os.Stderr, v)
	}
	fmt.Fprintf(os.Stderr, "fitness-explorer: %d violation(s); rules: spec ad-explorer-read-api section 10 (EX1-EX10)\n", len(r.Violations))
	os.Exit(1)
}
