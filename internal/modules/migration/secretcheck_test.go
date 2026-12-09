package migration_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/modules/migration"
)

func secretCol(t *testing.T, kind migration.SourceKind, head, col string) {
	t.Helper()
	err := migration.CheckSecretHeader(kind, []byte(head))
	var sc *migration.SecretColumnError
	if !errors.Is(err, migration.ErrSecretColumn) || !errors.As(err, &sc) || sc.Column != col {
		t.Errorf("%s %q: err = %v, want a secret column %q", kind, head, err, col)
	}
	if err != nil && strings.Contains(err.Error(), "CANARY") {
		t.Errorf("the refusal carries a value of the file: %v", err)
	}
}

func cleanHeader(t *testing.T, kind migration.SourceKind, head string) {
	t.Helper()
	if err := migration.CheckSecretHeader(kind, []byte(head)); err != nil {
		t.Errorf("%s %q: err = %v, want none", kind, head, err)
	}
}

// laps_column_export_aborts_before_persist, the header half: the pure check. The Upload half (no blob byte
// written) is TestUpload/laps_column_export_aborts_before_persist in upload_pg_test.go.
func TestCheckSecretHeader(t *testing.T) {
	t.Run("laps_column_export_aborts_before_persist_csv", func(t *testing.T) {
		secretCol(t, migration.SourceCSV, "Computer Name,LAPS Password,Expiry\r\nPC1,CANARY-p4ss,2026\r\n", "LAPS Password")
		secretCol(t, migration.SourceCSV, "\xef\xbb\xbfName,Recovery Password\n", "Recovery Password")
		secretCol(t, migration.SourceCSV, "Name,\"ms-Mcs-AdmPwd\"\nPC1,CANARY\n", "ms-Mcs-AdmPwd") // an attribute name, any case
		secretCol(t, migration.SourceCSV, "Name,mslaps-password\n", "mslaps-password")
		secretCol(t, migration.SourceCSV, "Name, laps_PASSWORD \n", "laps_PASSWORD")
		secretCol(t, migration.SourceCSV, "Name,Password\n", "Password")
	})
	t.Run("laps_column_export_aborts_before_persist_html", func(t *testing.T) {
		secretCol(t, migration.SourceHTML, "<html><table><tr><th>Name</th><th class=x><b>LAPS</b> Password</th></tr><tr><td>CANARY</td></tr>", "LAPS Password")
		secretCol(t, migration.SourceHTML, "<TABLE><TR><TH>Name<TH>x</TH><TH>BitLocker&nbsp;Recovery Key</TH>", "BitLocker Recovery Key")
	})
	t.Run("non_secret_columns_pass", func(t *testing.T) {
		// Only the whole label matches: these are ordinary ADMP columns.
		cleanHeader(t, migration.SourceCSV, "Name,Password Last Set,Password Never Expires,Password Expiry Time,User Must Change Password\n")
		cleanHeader(t, migration.SourceHTML, "<table><tr><th>Name</th><th>Password Last Set</th></tr>")
		cleanHeader(t, migration.SourceCSV, "")
		// A secret-looking value in a row is not a header: the value-level shape scan is the parser's (§6.4a.2).
		cleanHeader(t, migration.SourceCSV, "Name,Notes\nPC1,Password\n")
	})
	t.Run("xlsx_and_dump_defer_to_the_parser", func(t *testing.T) {
		cleanHeader(t, migration.SourceXLSX, "PK\x03\x04anything")
		cleanHeader(t, migration.SourceDBDump, "COPY public.x (laps_password) FROM stdin;")
	})
	t.Run("unreadable_headers_fail_closed", func(t *testing.T) {
		for name, head := range map[string]string{
			"utf16":     "N\x00a\x00m\x00e\x00,\x00L\x00A\x00P\x00S\x00 \x00P\x00a\x00s\x00s\x00w\x00o\x00r\x00d\x00\n\x00",
			"nul_html":  "<th>a\x00</th>",
			"long_line": strings.Repeat("a", migration.HeaderWindow),
		} {
			kind := migration.SourceCSV
			if name == "nul_html" {
				kind = migration.SourceHTML
			}
			if err := migration.CheckSecretHeader(kind, []byte(head)); !errors.Is(err, migration.ErrInvalid) {
				t.Errorf("%s: err = %v, want ErrInvalid", name, err)
			}
		}
		if err := migration.CheckSecretHeader("exe", []byte("x")); !errors.Is(err, migration.ErrInvalid) {
			t.Errorf("unknown kind: %v", err)
		}
	})
}
