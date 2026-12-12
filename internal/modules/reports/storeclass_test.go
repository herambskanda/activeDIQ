package reports_test

import (
	"os"
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/modules/reports"
)

// The authoriser reads a target class it does not know as a directory object and refuses it for having
// no connection, so the settings class must be on its store-class list.
func TestTargetClassSettingsIsStoreClass(t *testing.T) {
	src, err := os.ReadFile("../../platform/rbac/authorizer.go")
	if err != nil {
		t.Fatal(err)
	}
	_, list, ok := strings.Cut(string(src), "var storeClasses = []string{")
	if !ok {
		t.Fatal("store class list not found")
	}
	list, _, _ = strings.Cut(list, "}")
	if reports.TargetClassSettings != "report_settings" {
		t.Fatalf("class is %q", reports.TargetClassSettings)
	}
	if !strings.Contains(list, `"`+reports.TargetClassSettings+`"`) {
		t.Errorf("%q is not a store class", reports.TargetClassSettings)
	}
}
