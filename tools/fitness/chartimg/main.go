// Command chartimg is the fitness-chartimg job of ADR-0014 (CI1-CI5), run by `make ci`.
//
//	chartimg [check] [-root .]        CI1 import/AST scan, CI2 goldens, CI4 asm-vs-generic, CI5 bound tests and font manifest
//	chartimg run -out DIR [-tags T]   render the corpus into DIR (manifest.json + <case>.png): what each CI job uploads
//	chartimg compare [-mode exact|arm64] [-report FILE] DIR_A DIR_B   CI3 cross-profile pixel comparison (AC-GC-13 evidence)
//
// A part whose subject has not landed (internal/platform/chartimg, its corpus test, the CI5 tests, the font
// files) is printed as pending, which is not a pass; ADR-0014 stays `ratified` while any part is pending.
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
	if active {
		ok = report("CI1 imports, build tags, system fonts, single renderer", v) && ok
	} else {
		// The repo-wide half (no rasteriser import elsewhere) is active before the package exists.
		ok = report("CI1 (repo-wide half) no rasteriser outside "+pkgDir, v) && ok
		fmt.Printf("  pending   CI1 package half, CI2, CI4: %s not yet built (T-2135)\n", pkgDir)
	}
	if fv, fa := Fonts(*root); fa {
		ok = report("CI5 Plex font files match MANIFEST.sha256, OFL text present", fv) && ok
	} else {
		fmt.Printf("  pending   CI5 font manifest: %s/fonts not yet present (T-2135)\n", pkgDir)
	}
	have, err := CI5Present(*root)
	if err != nil {
		return fail(err)
	}
	missing := 0
	for _, t := range CI5Tests {
		if !have[t] {
			missing++
		}
	}
	switch {
	case missing == len(CI5Tests):
		fmt.Println("  pending   CI5 PDF/PNG/mail integration tests: none present yet (T-2135)")
	case missing > 0:
		for _, t := range CI5Tests {
			if !have[t] {
				fmt.Fprintln(os.Stderr, "CI5 bound test missing: "+t)
			}
		}
		ok = false
	default:
		v, err := CI5(*root)
		if err != nil {
			return fail(err)
		}
		ok = report("CI5 PDF, PNG and mail inline image agree; mail with a chart has the image", v) && ok
	}

	if active {
		tmp, err := os.MkdirTemp("", "chartimg-")
		if err != nil {
			return fail(err)
		}
		defer os.RemoveAll(tmp)
		out := filepath.Join(tmp, "native")
		if err := RunCorpus(*root, out, ""); err != nil {
			return fail(err)
		}
		gdir := filepath.Join(*root, filepath.FromSlash(goldenRel))
		if runtime.GOARCH == "amd64" {
			v, err := CI2(*root, out)
			if err != nil {
				return fail(err)
			}
			ok = report("CI2 corpus equals committed goldens ("+runtime.GOOS+"/amd64, byte-identical)", v) && ok
		} else {
			v, err := CI2(*root, out)
			if err != nil {
				return fail(err)
			}
			// Hash differences are expected off amd64; the contract there is CI3's tolerance against the goldens.
			_ = v
			cv, _, err := Compare(gdir, out, ModeArm64)
			if err != nil {
				return fail(err)
			}
			ok = report("CI2/CI3 corpus within the arm64 tolerance of the committed goldens ("+runtime.GOOS+"/"+runtime.GOARCH+")", cv) && ok
		}
		if runtime.GOARCH == "amd64" {
			v, err := CI4(*root, tmp)
			if err != nil {
				return fail(err)
			}
			ok = report("CI4 default rasteriser path equals generic path (-tags "+genericTag+")", v) && ok
		} else {
			fmt.Printf("  skipped   CI4 on %s: the generic path is the only path off amd64\n", runtime.GOARCH)
		}
	}
	if !ok {
		fmt.Fprintln(os.Stderr, "fitness-chartimg: FAIL; rules: knowledge/development/decisions/0014-chart-images-rendered-in-process-pure-go-no-browser.md (Fitness function)")
		return 1
	}
	fmt.Println("fitness-chartimg: ok (parts listed pending are not a pass; CI3 runs in the cross-profile workflow)")
	return 0
}

func runCmd(args []string) int {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	root := fs.String("root", ".", "repository root")
	out := fs.String("out", "", "output directory")
	tags := fs.String("tags", "", "go build tags")
	fs.Parse(args)
	if *out == "" {
		return fail(fmt.Errorf("-out is required"))
	}
	if err := RunCorpus(*root, *out, *tags); err != nil {
		return fail(err)
	}
	m, err := LoadManifest(*out)
	if err != nil {
		return fail(err)
	}
	if miss := MissingCases(m); len(miss) > 0 {
		fmt.Fprintln(os.Stderr, "fitness-chartimg: corpus incomplete, missing:", miss)
		return 1
	}
	fmt.Printf("fitness-chartimg: rendered %d cases with %s on %s/%s into %s\n", len(m.Cases), m.Go, m.GOOS, m.GOARC, *out)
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
