package migration_test

import (
	"os"
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/modules/migration"
)

// The authoriser reads a target class it does not know as a directory object and refuses it for having
// no connection, so both migration classes must be on its store-class list.
func TestTargetClassesAreStoreClasses(t *testing.T) {
	src, err := os.ReadFile("../../platform/rbac/authorizer.go")
	if err != nil {
		t.Fatal(err)
	}
	_, list, ok := strings.Cut(string(src), "var storeClasses = []string{")
	if !ok {
		t.Fatal("store class list not found")
	}
	list, _, _ = strings.Cut(list, "}")
	for _, c := range []string{migration.TargetClassProject, migration.TargetClassJob} {
		if !strings.Contains(list, `"`+c+`"`) {
			t.Errorf("%q is not a store class", c)
		}
	}
}
