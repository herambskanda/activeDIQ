package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
)

func main() {
	root := flag.String("root", ".", "repository root (the directory holding go.mod)")
	cg := flag.String("cg", "cha", "call graph: cha (widest; VTA-missing sites are marked CHA-only) or vta (narrower)")
	md := flag.Bool("md", false, "print a markdown table instead of text rows")
	check := flag.Bool("enforce", false, "fail on a read that is not proven pinned and not allow-listed (O-F4K.pin)")
	flag.Parse()
	cfg := defaultConfig(*root)
	cfg.CG = *cg
	res, err := scan(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "pinscan:", err)
		os.Exit(2)
	}
	if err := markCHAOnly(cfg, res); err != nil {
		fmt.Fprintln(os.Stderr, "pinscan:", err)
		os.Exit(2)
	}
	if *check {
		bad, err := enforce(res, *root)
		if err != nil {
			fmt.Fprintln(os.Stderr, "pinscan:", err)
			os.Exit(2)
		}
		for _, v := range bad {
			fmt.Fprintln(os.Stderr, v)
		}
		fmt.Printf("pinscan: %d roots, %d read sites, %d violation(s)\n", len(res.Roots), len(res.Sites), len(bad))
		if len(bad) > 0 {
			os.Exit(1)
		}
		return
	}
	unp := 0
	for _, s := range res.Sites {
		if s.Class != "pinned" {
			unp++
		}
	}
	fmt.Printf("pinscan (%s): %d roots, %d distinct sinks, %d call sites, %d not proven pinned, %d functions reached\n",
		*cg, len(res.Roots), res.SinkCount, len(res.Sites), unp, res.Scanned)
	if *md {
		fmt.Println("\n| file:line | caller | sink (layer) | phases | how the DC is chosen | class | shortest path |\n| --- | --- | --- | --- | --- | --- | --- |")
	}
	for _, s := range res.Sites {
		file := s.File
		if s.CHAOnly {
			s.Via += "  [CHA-only]"
		}
		if *md {
			fmt.Printf("| `%s:%d` | `%s` | %s (%s) | %s | %s | %s | %s |\n", file, s.Pos.Line, s.Caller, s.Sink, s.Layer, phasesStr(s.Phases), s.How, s.Class, s.Via)
		} else {
			fmt.Printf("%s:%d | %s | %s (%s) | %s | %s | %s | via %s\n", file, s.Pos.Line, s.Caller, s.Sink, s.Layer, phasesStr(s.Phases), s.How, s.Class, s.Via)
		}
	}
	fmt.Println("\nroots:")
	for _, r := range res.Roots {
		fmt.Println("  " + r)
	}
}

// phasesStr shortens a long phase list: over-approximate graphs reach most phases from shared helpers.
func phasesStr(p []string) string {
	if len(p) > 4 {
		return fmt.Sprintf("%d phases (%s,...)", len(p), strings.Join(p[:3], ","))
	}
	return strings.Join(p, ",")
}

// markCHAOnly records, per site, the phases the narrower type-flow graph also finds. With -cg=vta there is
// nothing to compare.
func markCHAOnly(cfg Config, res *Result) error {
	if cfg.CG != "cha" {
		for i := range res.Sites {
			res.Sites[i].VTAPhases = res.Sites[i].Phases
		}
		return nil
	}
	cfg.CG = "vta"
	v, err := scan(cfg)
	if err != nil {
		return err
	}
	in := map[string][]string{}
	for _, s := range v.Sites {
		in[fmt.Sprintf("%s:%d|%s", s.File, s.Pos.Line, s.Sink)] = s.Phases
	}
	for i := range res.Sites {
		s := &res.Sites[i]
		ph, ok := in[fmt.Sprintf("%s:%d|%s", s.File, s.Pos.Line, s.Sink)]
		s.VTAPhases, s.CHAOnly = ph, !ok
	}
	return nil
}
