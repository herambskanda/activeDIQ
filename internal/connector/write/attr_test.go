package write

import (
	"os/exec"
	"strings"
	"testing"
)

// AllowedAttr cannot be constructed outside the package (connector-contract §8.10.4): a composite
// literal naming its field does not compile, while the CheckAttribute path does.
func TestAllowedAttr_not_constructible_outside_package(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Fatal("go toolchain not found")
	}
	out, err := exec.Command("go", "build", "-o", "/dev/null", "../../../tools/analyzers/attrtoken/forge-fixtures/testdata/forge").CombinedOutput()
	if err == nil {
		t.Fatal("testdata/forge compiled: AllowedAttr can be forged outside package write")
	}
	if !strings.Contains(string(out), "unexported field name") {
		t.Fatalf("forge failed for the wrong reason:\n%s", out)
	}
	if out, err := exec.Command("go", "vet", "../../../tools/analyzers/attrtoken/forge-fixtures/testdata/ok").CombinedOutput(); err != nil {
		t.Fatalf("testdata/ok does not compile:\n%s", out)
	}
}
