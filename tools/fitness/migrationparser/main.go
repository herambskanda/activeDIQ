// Command migrationparser is the fitness-migration-parser job (M2c-F5 S0, ADR-0002 amendment "parser
// process role", e2-11 §7 and AC-05, AC-11): the importer's file parsers run in their own OS process and
// the server never parses bytes in-process.
//
//	MP1  no in-process parse: nothing outside cmd/migration-parser and internal/migrationparser imports
//	     the parser packages (only internal/migrationparser/wire, the framed protocol) or a document
//	     library; internal/modules/migration imports no archive, compression, csv, xml or html library
//	MP2  the parser process sandbox, in source: no network, no os/exec, no database, no file-system write
//	MP3  AC-11 no script-execution route: no plugin, template or script-engine import in the module or
//	     the parser tree, no process API in either (it lives in internal/platform/proc), only
//	     internal/modules/migration/parserhost calls proc.StartParser, no shell in an argv there or in proc
//	MP4  the host starts its parser through proc.StartParser, and proc carries both isolations: a
//	     *_linux.go naming the cgroup limits and a *_windows.go naming the Job Object limits
//	MZ1  FF-SP5 for the importer formats: a FuzzParse<FORMAT> target per format (csv, xlsx, html; the
//	     dump format joins with its slice, S13), seeded, not skipped, run nightly for at least 10 minutes
//
//	MS1  e2-11 §9 does not say a dump upload is deleted (a dump is never stored, AC-14a)
//
// Parts whose subject does not exist yet (MP2, MP4, MZ1 until the parser lands in S2 and S3) are
// printed as pending: not a pass. They turn active by themselves when the code appears (the convention of
// fitness-group-member and fitness-keys). MP1 and the server half of MP3 are active today.
package main

import (
	"flag"
	"fmt"
	"os"
	"sort"
)

func main() {
	root := flag.String("root", ".", "repository root (the directory holding go.mod)")
	flag.Parse()
	vs, pending, err := Check(*root)
	if err != nil {
		fmt.Fprintln(os.Stderr, "fitness-migration-parser:", err)
		os.Exit(2)
	}
	sort.Strings(pending)
	for _, p := range pending {
		fmt.Printf("  pending   %s (not yet checked, not a pass)\n", p)
	}
	if len(vs) == 0 {
		fmt.Println("fitness-migration-parser: ok (MP1-MP4, MZ1 as listed; pending parts above)")
		return
	}
	for _, v := range vs {
		fmt.Fprintln(os.Stderr, v)
	}
	fmt.Fprintf(os.Stderr, "fitness-migration-parser: %d violation(s); rules: ADR-0002 parser-process amendment, e2-11 §7, AC-05, AC-11\n", len(vs))
	os.Exit(1)
}
