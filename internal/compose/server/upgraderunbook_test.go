package server

import (
	"os"
	"strings"
	"testing"
)

// The upgrade runbook's backup step must keep the key material out of the database backup set (TM-TB5-T4);
// a whole-install archive beside the backup hands over the directory credentials. The KEK settings are named
// through this package's constants (FF-KEY-3), so renaming one fails this test until the runbook follows.
func TestUpgradeRunbookKeepsKeysOutOfTheBackup(t *testing.T) {
	b, err := os.ReadFile("../../../knowledge/development/runbooks/upgrade.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"TM-TB5-T4", EnvKEKDir, EnvKEKPassphraseFile, "same backup set", "KEK that was in force"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("runbooks/upgrade.md backup step no longer mentions %q", want)
		}
	}
}
