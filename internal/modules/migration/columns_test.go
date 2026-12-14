package migration_test

import (
	"context"
	"encoding/csv"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/modules/migration"
)

func fixtureHeader(t *testing.T) []string {
	t.Helper()
	f, err := os.Open("testdata/admp-users/users.csv")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rows, err := csv.NewReader(f).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	return rows[0]
}

func TestColumnClasses(t *testing.T) {
	want := map[string]migration.Class{
		"givenName": migration.ClassExact, "sn": migration.ClassExact, "displayname": migration.ClassExact,
		"telephoneNumber": migration.ClassExact, "mobile": migration.ClassExact, "homePhone": migration.ClassExact,
		"department": migration.ClassExact, "company": migration.ClassExact, "physicalDeliveryOfficeName": migration.ClassExact,
		"description": migration.ClassExact, "samAccountName": migration.ClassChanged,
		"memberOf": migration.ClassManual, "OUName": migration.ClassManual, "templateName": migration.ClassManual,
		"userAccountControl": migration.ClassManual, "name": migration.ClassManual,
		"accountExpires": migration.ClassNotSupported, "profilePath": migration.ClassNotSupported,
		"homeDirectory": migration.ClassNotSupported, "homeDrive": migration.ClassNotSupported,
		"userWorkstations": migration.ClassNotSupported, "managedby": migration.ClassNotSupported,
	}
	header := fixtureHeader(t)
	if len(header) != len(want) {
		t.Fatalf("fixture has %d columns, want %d", len(header), len(want))
	}
	for i, h := range append(header, "somethingElse") {
		w, ok := want[h]
		if !ok {
			w = migration.ClassManual
		}
		// A column item needs no config and never becomes a proposal, whatever else it claims.
		c, err := migration.Classify(context.Background(), nil, nil, i, migration.Item{Ref: "c", Kind: "csv_column", Name: h, Script: "x", Config: []byte(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		if c.Class != w || c.Proposal != nil || c.Detail != "" || c.Item.Script != "" || len(c.Item.Config) != 0 {
			t.Errorf("%s: class %s (want %s), %+v", h, c.Class, w, c)
		}
		if (c.Class == migration.ClassChanged) != (len(c.Item.Diff) > 0) ||
			(c.Class == migration.ClassManual || c.Class == migration.ClassNotSupported) != (c.Reason != "") {
			t.Errorf("%s: breaks the table's CHECKs: %+v", h, c)
		}
	}
}

// The upload's header check passes the demo fixture and refuses ADMP's documented samples, which carry a
// password column.
func TestADMPSampleHeaders(t *testing.T) {
	b, err := os.ReadFile("testdata/admp-users/users.csv")
	if err != nil {
		t.Fatal(err)
	}
	if err := migration.CheckSecretHeader(migration.SourceCSV, b); err != nil {
		t.Errorf("fixture refused: %v", err)
	}
	for _, h := range []string{
		"givenName,sn,samAccountName,password,memberOf,telephoneNumber,department,profilePath,homeDirectory,homeDrive,managedby",
		"name,givenName,samAccountName,memberOf,userWorkstations,password",
	} {
		var sc *migration.SecretColumnError
		if err := migration.CheckSecretHeader(migration.SourceCSV, []byte(h+"\n"+strings.Repeat("x,", 5)+"x\n")); !errors.As(err, &sc) {
			t.Errorf("%q: %v", h, err)
		}
	}
}
