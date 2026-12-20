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
	adr := flag.String("adr", DefaultADR, "the ADR whose dag block is the source of the kernel import DAG (relative to -root)")
	o8Lab := flag.Bool("o8-lab", false, "also run the O8 tests that need the Samba lab (-tags lab; make lab-up first); without it they must exist and are listed as not run")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	rep, err := Check(*root, *adr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "fitness-operation:", err)
		os.Exit(2)
	}
	existing, pending := 0, 0
	fmt.Printf("fitness-operation O9: kernel import DAG from %s (%d packages)\n", rep.ADR, len(rep.Pkgs))
	for _, p := range rep.Pkgs {
		state := "existing"
		if p.Existing {
			existing++
		} else {
			state, pending = "pending ", pending+1
		}
		fmt.Printf("  %s  %-18s %s\n", state, p.Name, p.Dir)
	}
	fmt.Printf("fitness-operation O9: %d existing, %d pending (not yet checked), %d import edge(s) among the listed packages checked\n", existing, pending, rep.Edges)
	o1, err := CheckO1(*root)
	if err != nil {
		fmt.Fprintln(os.Stderr, "fitness-operation:", err)
		os.Exit(2)
	}
	rep.Violations = append(rep.Violations, o1...)
	o2, err := CheckO2(*root)
	if err != nil {
		fmt.Fprintln(os.Stderr, "fitness-operation:", err)
		os.Exit(2)
	}
	rep.Violations = append(rep.Violations, o2...)
	o4, err := CheckO4(*root)
	if err != nil {
		fmt.Fprintln(os.Stderr, "fitness-operation:", err)
		os.Exit(2)
	}
	rep.Violations = append(rep.Violations, o4...)
	pv, err := CheckProvenance(*root)
	if err != nil {
		fmt.Fprintln(os.Stderr, "fitness-operation:", err)
		os.Exit(2)
	}
	rep.Violations = append(rep.Violations, pv...)
	o3, o3rep, err := CheckO3(*root, *adr)
	if err != nil {
		// Fail closed, as for the type-aware half of O1: a tree O3 cannot load or type-check never
		// passes. When other checks already found violations (an import cycle is itself an O9
		// violation, a banned import an O2 one) report them, with the reason O3 could not run.
		if len(rep.Violations) == 0 {
			fmt.Fprintln(os.Stderr, "fitness-operation:", err)
			os.Exit(2)
		}
		fmt.Fprintln(os.Stderr, "fitness-operation: O3 did not run:", err)
	} else {
		rep.Violations = append(rep.Violations, o3...)
		fmt.Printf("fitness-operation O3: %d SQL write site(s) to configuration tables, %d (root, table) pair(s): %d guarded by a step.Step or a system row, %d pending under %d convert rows (not passes); %d system rows checked\n", o3rep.Sites, o3rep.Roots, o3rep.Guarded, o3rep.PendingPairs, len(o3rep.Pending), o3rep.System)
		for _, p := range o3rep.Pending {
			fmt.Printf("  pending   O3     %s (not yet converted to a step.Step writer, not a pass)\n", p)
		}
	}
	i2, err := CheckI2(*root)
	if err != nil {
		fmt.Fprintln(os.Stderr, "fitness-operation:", err)
		os.Exit(2)
	}
	rep.Violations = append(rep.Violations, i2...)
	o8, o8rep, err := CheckO8(ctx, *root, *o8Lab, GoTestRunner)
	if err != nil {
		fmt.Fprintln(os.Stderr, "fitness-operation:", err)
		os.Exit(2)
	}
	rep.Violations = append(rep.Violations, o8...)
	fmt.Printf("fitness-operation O8: %d manifest clauses, %d pinned by tests (%d tests ran and passed), %d pending\n", o8rep.Clauses, o8rep.Pinned, o8rep.Ran, len(o8rep.Gaps))
	for _, g := range o8rep.Gaps {
		fmt.Printf("  pending   O8     %s (not yet checked, not a pass)\n", g)
	}
	for _, l := range o8rep.LabNotRun {
		fmt.Printf("  not run   O8     %s (needs the Samba lab: make lab-up, then -o8-lab; not a pass)\n", l)
	}
	typed, err := CheckTyped(*root)
	if err != nil {
		// Fail closed: a tree that cannot be type-checked never passes. When violations are already
		// known (an import cycle is itself an O9 violation) report them, with the reason O1's
		// type-aware half could not run.
		if len(rep.Violations) == 0 {
			fmt.Fprintln(os.Stderr, "fitness-operation:", err)
			os.Exit(2)
		}
		fmt.Fprintln(os.Stderr, "fitness-operation: type-aware O1/O2 did not run:", err)
	}
	rep.Violations = append(rep.Violations, typed...)
	opin, opinRep, err := CheckOpin(*root)
	if err != nil {
		// Fail closed, as for the type-aware O1/O2 half.
		if len(rep.Violations) == 0 {
			fmt.Fprintln(os.Stderr, "fitness-operation:", err)
			os.Exit(2)
		}
		fmt.Fprintln(os.Stderr, "fitness-operation: O-F4K.create-verify and O-F4K.verdict did not run:", err)
	}
	rep.Violations = append(rep.Violations, opin...)
	fmt.Printf("fitness-operation O-F4K: %d create(s), %d ref write(s), %d recorded object assignment(s) checked\n", opinRep.Creates, opinRep.Refs, opinRep.Objects)
	for _, p := range pendingChecks {
		fmt.Printf("  pending   %-6s %s (owner %s; not yet checked, not a pass)\n", p.id, p.what, p.ticket)
	}
	if len(rep.Violations) == 0 {
		fmt.Println("fitness-operation: ok (O1, O2, O3, I2, O4 SQL half, O8, O9, O-F4K; pending checks listed above)")
		return
	}
	for _, v := range rep.Violations {
		fmt.Fprintln(os.Stderr, v)
	}
	fmt.Fprintf(os.Stderr, "fitness-operation: %d violation(s); rules: %s (O1/O2 rule 2, O3 rule 10, O4 rule 3, O8 pipeline behaviour, O9 rule 13)\n", len(rep.Violations), rep.ADR)
	os.Exit(1)
}

// pendingChecks are the ADR-0005 checks whose guarded code has not landed. They are listed on every
// run, never skipped silently; the owning ticket removes its line when it lands the check.
var pendingChecks = []struct{ id, what, ticket string }{
	{"O5-O7", "registry completeness, contract coverage, contract behaviour (operationtest.Contract)", "T-0392"},
}
