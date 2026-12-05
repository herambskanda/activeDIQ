package main

import (
	"strings"
	"testing"
)

func TestFailureTailKeepsTheNameOfAFailedTest(t *testing.T) {
	log := "=== RUN   TestA\n    --- FAIL: TestA/sub (1.00s)\n" + strings.Repeat("later log line\n", 100) + "FAIL\n"
	got := failureTail(log)
	if !strings.Contains(got, "--- FAIL: TestA/sub") || !strings.HasSuffix(got, "FAIL") {
		t.Fatalf("lost the failed test or the end:\n%s", got)
	}
	if n := strings.Count(got, "\n"); n > 45 {
		t.Fatalf("%d lines", n)
	}
}

func TestFailureTailOfAShortLogIsTheLog(t *testing.T) {
	log := "--- FAIL: TestA (1.00s)\nFAIL\n"
	if got := failureTail(log); got != "--- FAIL: TestA (1.00s)\nFAIL" {
		t.Fatalf("%q", got)
	}
}
