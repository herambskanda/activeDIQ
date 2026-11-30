// Command connectorrepl is the fitness-connector-repl job (T-1724): connector-contract "Fitness
// functions added in v1.3", checks RX1 to RX6, the guard on the one decoder for DC-constructed
// replication XML (§5.7).
//
//	RX1  only internal/connector/ad/replxml imports encoding/xml; the exceptions are in xmlusers.txt
//	     and named on the contract page                                           (static, this tool)
//	RX2  replxml's X6 import deny list, Strict true, no CharsetReader/Entity, xml.Directive returns
//	                                                                              (static, this tool)
//	RX3  Test_replxml_hostile_corpus                                              (bound test)
//	RX4  five fuzz targets present, not skipped, seeds and committed crashers replay; -fuzz runs
//	     them for -fuzz-time (60s on a PR), -nightly for 10 minutes each          (static, bound, fuzz)
//	RX5  proto rules: tools/fitness/proto (fitness-proto), plus the bound reserved_test.go tests
//	RX6  TestReadReplicationStatus_no_repsFrom, and no repsFrom/repsTo in non-test connector files
//
// A missing, failed or skipped bound test fails. Every message starts with the rule id. Each check has
// a failing fixture in check_test.go and a throw-away tree in tools/ci/proof.sh.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"time"
)

// NightlyFuzzTime is the RX4 nightly time per fuzz target.
const NightlyFuzzTime = 10 * time.Minute

func fuzzDuration(perPR time.Duration, nightly bool) time.Duration {
	if nightly {
		return NightlyFuzzTime
	}
	return perPR
}

func main() {
	root := flag.String("root", ".", "repository root (the directory holding go.mod)")
	static := flag.Bool("static-only", false, "run only the static checks (RX1, RX2, RX4 static, RX6 static)")
	fuzz := flag.Bool("fuzz", false, "run only the RX4 fuzz runs")
	fuzzTime := flag.Duration("fuzz-time", 60*time.Second, "RX4: time per fuzz target on a PR")
	nightly := flag.Bool("nightly", false, "RX4: 10 minutes per fuzz target (with -fuzz)")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	c := DefaultConfig(*root)

	var vs []Violation
	if *fuzz {
		vs = Fuzz(ctx, c, fuzzDuration(*fuzzTime, *nightly))
	} else {
		vs = append(vs, CheckRX1(c)...)
		vs = append(vs, CheckRX2(c)...)
		vs = append(vs, CheckRX4Static(c)...)
		vs = append(vs, CheckRX6Static(c)...)
		if !*static {
			bv, err := RunBound(ctx, c, nil)
			if err != nil {
				fmt.Fprintln(os.Stderr, "fitness-connector-repl:", err)
				os.Exit(2)
			}
			vs = append(vs, bv...)
		}
	}
	if len(vs) == 0 {
		fmt.Println("fitness-connector-repl: ok")
		return
	}
	for _, v := range vs {
		fmt.Fprintln(os.Stderr, v)
	}
	fmt.Fprintf(os.Stderr, "fitness-connector-repl: %d violation(s)\n", len(vs))
	os.Exit(1)
}
