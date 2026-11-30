package main

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/skenzeriq/activediq/tools/fitness/internal/boundtest"
)

// bound lists the tests the job runs. A missing, failed or skipped one fails (boundtest).
func bound(c Config) []boundtest.Test {
	repl := "./" + c.ReplDir
	return []boundtest.Test{
		{Check: "RX3", Name: "Test_replxml_hostile_corpus", Pkgs: []string{repl},
			What: "every committed hostile file decodes within X2 to X6 or fails with a DecodeError, within the byte bound and 100 ms (connector-contract RX3)"},
		{Check: "RX6", Name: "TestReadReplicationStatus_no_repsFrom", Pkgs: []string{"./internal/connector/ad"},
			What: "the attribute names the LDAP layer may request for ReadReplicationStatus are exactly the four in ReplicationAttribute (§5.6 rule 3)"},
		{Check: "RX5", Name: "TestServiceRPCs", Pkgs: []string{"./internal/proto/activediq/connector/v1"},
			What: "the connector service has exactly ten RPCs (RX5 reserved_test.go count)"},
		{Check: "RX5", Name: "TestOperationNumbersAreStable", Pkgs: []string{"./internal/proto/activediq/connector/v1"},
			What: "OPERATION_READ_REPLICATION_STATUS is 9 (RX5)"},
	}
}

// replayTest is the RX4 per-PR seed run: the five targets replayed over their seed corpus and the
// committed crash inputs in testdata/fuzz, as plain tests.
func replayTests(c Config) []boundtest.Test {
	var out []boundtest.Test
	for _, t := range c.FuzzTargets {
		out = append(out, boundtest.Test{Check: "RX4", Name: t, Pkgs: []string{"./" + c.ReplDir},
			What: "the fuzz target replays its seed corpus and every committed crash input without a failure (X8)"})
	}
	return out
}

// RunBound runs the bound tests and the RX4 replay.
func RunBound(ctx context.Context, c Config, run boundtest.Runner) ([]Violation, error) {
	if run == nil {
		run = boundtest.GoTest
	}
	fails, err := boundtest.Run(ctx, c.Root, append(bound(c), replayTests(c)...), run)
	if err != nil {
		return nil, err
	}
	var vs []Violation
	for _, f := range fails {
		vs = append(vs, Violation{f.Check, f.Where, f.Kind + ": " + f.Msg})
	}
	return vs, nil
}

var failingInput = regexp.MustCompile(`(?m)Failing input written to (\S+)`)

// FuzzOne runs one fuzz target for d. A failure names the crash input; a run that did not fuzz
// (target missing, skipped, no `fuzz: elapsed`) fails too. The crash input is written by go under
// the package's testdata/fuzz/<Target>/ and must be committed before the fix merges.
func FuzzOne(ctx context.Context, c Config, target string, d time.Duration) *Violation {
	pkg := "./" + c.ReplDir
	cmd := exec.CommandContext(ctx, "go", "test", "-count=1", "-run", "^$", "-fuzz", "^"+target+"$", "-fuzztime", d.String(), pkg)
	cmd.Dir = c.Root
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	if err != nil {
		msg := fmt.Sprintf("%s failed after at most %s", target, d)
		if m := failingInput.FindStringSubmatch(out.String()); m != nil {
			msg += "; crash input " + filepath.ToSlash(m[1]) + " — commit it to the corpus before the fix merges"
		} else {
			msg += " with no crash input written: " + tail(out.String())
		}
		return &Violation{"RX4", pkg, msg}
	}
	if !strings.Contains(out.String(), "fuzz: elapsed") {
		return &Violation{"RX4", pkg, target + " did not fuzz (no `fuzz: elapsed` output): the target is missing or skipped"}
	}
	fmt.Printf("RX4 %s: ok (%s)\n", target, d)
	return nil
}

func tail(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 600 {
		s = "…" + s[len(s)-600:]
	}
	return s
}

// Fuzz runs every target in turn for d each and returns every failure (not just the first), so a
// nightly run names every crashing input.
func Fuzz(ctx context.Context, c Config, d time.Duration) []Violation {
	var vs []Violation
	for _, t := range c.FuzzTargets {
		if v := FuzzOne(ctx, c, t, d); v != nil {
			vs = append(vs, *v)
		}
	}
	return vs
}
