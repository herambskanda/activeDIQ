package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// A non-test file that starts with '//line x_test.go:1' holds a step.Step escape plus the allow
// directive that is meant for tests only. O1 must still report it, at the file's real path (T-1423).
func TestO1TypesLineDirectiveDoesNotMakeATestFile(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("no go toolchain")
	}
	if os.Getenv("GOFLAGS") == "-mod=vendor" {
		t.Skip("vendor mode")
	}
	const stepSrc = "package step\n\ntype Step struct{ s *int }\n"
	const lined = "//line x_test.go:1\npackage a\n\n" + stepImport +
		"func smuggle(s step.Step) {\n\t//fitness:allow-step-escape claims to be a test\n\tg := func() { _ = s }\n\tg()\n}\n"
	root := tree(t, fixtureDAG, map[string]string{
		"internal/platform/operation/step/step.go": stepSrc,
		"internal/modules/a/a.go":                  lined,
	})
	vs, err := CheckO1Types(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(vs) == 0 {
		t.Fatal("no O1 violation: the //line directive earned the test-file allowance")
	}
	for _, v := range vs {
		if !strings.HasPrefix(v.Pos, "internal/modules/a/a.go:") {
			t.Errorf("violation names %q, want the real file internal/modules/a/a.go", v.Pos)
		}
	}
	if !strings.Contains(vs[0].Msg, "closure") {
		t.Errorf("message = %q, want the closure-capture finding", vs[0].Msg)
	}
}
