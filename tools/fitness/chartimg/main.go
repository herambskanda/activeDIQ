// Command chartimg is the fitness-chartimg job of ADR-0014 (CI1-CI5), run by `make ci`.
//
//	chartimg [check] [-root .]        CI1 import/AST scan, CI2 goldens, CI4 asm-vs-generic, CI5 bound tests (incl. font pins)
//	chartimg run -out DIR [-tags T] [-goarch A -exec P]   the package's TestDump into DIR (<case>.rgba + meta.json): what each CI job uploads
//	chartimg compare [-mode exact|arm64] [-report FILE] DIR_A DIR_B   CI3 cross-profile pixel comparison (AC-GC-13 evidence)
//
// Every part is required: a missing package, golden or bound test fails the gate.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

func main() {
	args := os.Args[1:]
	cmd := "check"
	if len(args) > 0 && args[0] != "" && args[0][0] != '-' {
		cmd, args = args[0], args[1:]
	}
	switch cmd {
	case "check":
		os.Exit(check(args))
	case "run":
		os.Exit(runCmd(args))
	case "compare":
		os.Exit(compareCmd(args))
	default:
		fmt.Fprintln(os.Stderr, "usage: chartimg [check|run|compare]")
		os.Exit(2)
	}
}

func fail(err error) int {
	fmt.Fprintln(os.Stderr, "fitness-chartimg:", err)
	return 2
}

func report(title string, v []string) bool {
	for _, s := range v {
		fmt.Fprintln(os.Stderr, s)
	}
	if len(v) == 0 {
		fmt.Printf("  pass      %s\n", title)
		return true
	}
	return false
}

func check(args []string) int {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	root := fs.String("root", ".", "repository root")
	fs.Parse(args)
	ok := true

	v, active, err := CI1(*root)
	if err != nil {
		return fail(err)
	}
	if !active {
		v = append(v, "CI1 "+pkgDir+" does not exist: the renderer is the one place chart images are drawn (ADR-0014 decision 1)")
	}
	ok = report("CI1 imports, build tags, system fonts, single renderer", v) && ok
	if !active {
		return 1
	}

	v, err = CI5(*root)
	if err != nil {
		return fail(err)
	}
	ok = report("CI5 PDF, PNG and mail inline image use the renderer's pixels; Plex fonts pinned, OFL text present", v) && ok

	tmp, err := os.MkdirTemp("", "chartimg-")
	if err != nil {
		return fail(err)
	}
	defer os.RemoveAll(tmp)
	out := filepath.Join(tmp, "native")
	if err := DumpTo(*root, out, RunOpts{}); err != nil {
		return fail(err)
	}
	d, err := LoadDump(out)
	if err != nil {
		return fail(err)
	}
	if runtime.GOARCH == "amd64" {
		v, err := CI2(*root, d)
		if err != nil {
			return fail(err)
		}
		ok = report("CI2 corpus equals committed goldens ("+runtime.GOOS+"/amd64, byte-identical)", v) && ok
		v, err = CI4(*root, tmp)
		if err != nil {
			return fail(err)
		}
		ok = report("CI4 default rasteriser path within the arm64 bound of the generic path (-tags "+genericTag+")", v) && ok
	} else {
		// Goldens are amd64 hashes; here only the arm64 tolerance against an amd64 dump (the CI3 workflow) applies.
		fmt.Printf("  skipped   CI2/CI4 on %s: goldens are amd64 hashes and the generic path is the only path here; CI3 judges this profile\n", runtime.GOARCH)
	}
	if !ok {
		fmt.Fprintln(os.Stderr, "fitness-chartimg: FAIL; rules: knowledge/development/decisions/0014-chart-images-rendered-in-process-pure-go-no-browser.md (Fitness function)")
		return 1
	}
	fmt.Println("fitness-chartimg: ok (CI3 runs in the cross-profile workflow .github/workflows/chartimg.yml)")
	return 0
}

func runCmd(args []string) int {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	root := fs.String("root", ".", "repository root")
	out := fs.String("out", "", "output directory")
	tags := fs.String("tags", "", "go build tags")
	goarch := fs.String("goarch", "", "cross-compile for this GOARCH (needs -exec)")
	execer := fs.String("exec", "", "go test -exec program, e.g. qemu-aarch64-static")
	fs.Parse(args)
	if *out == "" {
		return fail(fmt.Errorf("-out is required"))
	}
	if err := DumpTo(*root, *out, RunOpts{Tags: *tags, GOARCH: *goarch, Exec: *execer}); err != nil {
		return fail(err)
	}
	d, err := LoadDump(*out)
	if err != nil {
		return fail(err)
	}
	g, err := loadGolden(*root)
	if err != nil {
		return fail(err)
	}
	if len(d.Cases) != len(g.Pixels) {
		fmt.Fprintf(os.Stderr, "fitness-chartimg: corpus has %d cases, goldens %d\n", len(d.Cases), len(g.Pixels))
		return 1
	}
	fmt.Printf("fitness-chartimg: rendered %d cases with %s on %s/%s into %s\n", len(d.Cases), d.Meta.Go, d.Meta.GOOS, d.Meta.GOARCH, *out)
	return 0
}

func compareCmd(args []string) int {
	fs := flag.NewFlagSet("compare", flag.ExitOnError)
	mode := fs.String("mode", ModeExact, "exact (windows/amd64 vs linux/amd64) or arm64 (linux/arm64 vs linux/amd64)")
	rep := fs.String("report", "", "write the measurements (calibration data, AC-GC-13 evidence) as JSON to this file")
	fs.Parse(args)
	if fs.NArg() != 2 {
		return fail(fmt.Errorf("compare needs two directories"))
	}
	v, r, err := Compare(fs.Arg(0), fs.Arg(1), *mode)
	if err != nil {
		return fail(err)
	}
	if *rep != "" && r != nil {
		b, _ := json.MarshalIndent(r, "", "  ")
		if err := os.WriteFile(*rep, append(b, '\n'), 0o644); err != nil {
			return fail(err)
		}
	}
	for _, s := range v {
		fmt.Fprintln(os.Stderr, s)
	}
	if r != nil {
		fmt.Printf("  measured  %d cases, worst channel diff %d/255, worst over-tolerance fraction %.6f%%\n", len(r.Stats), r.WorstMaxDiff, 100*r.WorstOverTolFrac)
	}
	if len(v) > 0 {
		fmt.Fprintf(os.Stderr, "fitness-chartimg: FAIL CI3 (%s): %d violation(s)\n", *mode, len(v))
		return 1
	}
	fmt.Printf("fitness-chartimg: ok CI3 (%s)\n", *mode)
	return 0
}
