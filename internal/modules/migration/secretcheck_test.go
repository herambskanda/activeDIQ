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
		cleanHeader(t, migration.SourceCSV, "Name,Description\r\nalice,password")
		cleanHeader(t, migration.SourceCSV, "Name,Description\r\nkiosk,Temporary Password")
		cleanHeader(t, migration.SourceCSV, "Time,Technician,Attribute,Action\r\n2026-12-01,bob,unicodePwd,Reset")
		cleanHeader(t, migration.SourceCSV, "Time,Technician,Attribute Changed\r\n2026-12-01,bob,unicodePwd\r\n")
		cleanHeader(t, migration.SourceHTML, "<table><tr><th>Name</th><th>Description</th></tr><tr><td>alice</td><td>Password</td></tr>")
		cleanHeader(t, migration.SourceHTML, "<table><tr><td>Name</td><td>Description</td></tr><tr><td>alice</td><td>Password</td></tr>")
	})
	// Every bypass found by the code review and the high-risk review, each of which once passed.
	t.Run("csv_bypasses_are_refused", func(t *testing.T) {
		secretCol(t, migration.SourceCSV, "Name,a\"b,Password,x\n", "Password")                          // a quote inside a cell does not open quoting
		secretCol(t, migration.SourceCSV, "Title a\"b\nName,Password\n", "Password")                     // ...so it cannot swallow the line break
		secretCol(t, migration.SourceCSV, "LAPS report 2026\r\nName,LAPS Password\r\n", "LAPS Password") // title line
		secretCol(t, migration.SourceCSV, "\r\n\r\nName,LAPS Password\r\n", "LAPS Password")             // blank first lines
		secretCol(t, migration.SourceCSV, "Name\rPassword\r", "Password")                                // bare CR line ends
		secretCol(t, migration.SourceCSV, "Name\r\nPassword", "Password")                                // last record without a line end
		secretCol(t, migration.SourceCSV, "Name,\"Pass\"\"word\"x,Default Password\n", "Default Password")
		secretCol(t, migration.SourceCSV, "Name,Default Password\n", "Default Password")
		secretCol(t, migration.SourceCSV, "Name,Temporary Password\n", "Temporary Password")
		secretCol(t, migration.SourceCSV, "Name,Pass\u00adword\n", "Password") // soft hyphen is invisible
		secretCol(t, migration.SourceCSV, "Name,Pass\u200bword\n", "Password") // zero-width space
	})
	t.Run("csv_window_cuts_are_refused", func(t *testing.T) {
		pad := strings.Repeat("x", migration.HeaderWindow)
		for name, head := range map[string]string{
			"unterminated_quote":      "Name,\"Password,x\n",
			"quoted_cell_runs_past":   ("\"a\n" + pad)[:migration.HeaderWindow],
			"quoted_newline_then_cut": "\"a\n" + pad[:migration.HeaderWindow-4],
			"first_line_past_window":  pad,
		} {
			if len(head) > migration.HeaderWindow {
				head = head[:migration.HeaderWindow]
			}
			if err := migration.CheckSecretHeader(migration.SourceCSV, []byte(head)); !errors.Is(err, migration.ErrInvalid) && !errors.Is(err, migration.ErrSecretColumn) {
				t.Errorf("%s: err = %v, want a refusal", name, err)
			}
		}
		// A quoted cell that closes in the window and a header after it is still read.
		secretCol(t, migration.SourceCSV, "\"a\nb\",Password\n", "Password")
	})
	t.Run("html_bypasses_are_refused", func(t *testing.T) {
		secretCol(t, migration.SourceHTML, "<table><tr><td>Name</td><td>LAPS Password</td></tr>", "LAPS Password") // td header cells
		secretCol(t, migration.SourceHTML, "<table><tr><TD>Name<TD>Password</TR>", "Password")                     // end tags omitted
		secretCol(t, migration.SourceHTML, "<table><tr><th>Name</th><th>Pass&shy;word</th></tr>", "Password")      // entity soft hyphen
		secretCol(t, migration.SourceHTML, "<html><body><h1>Report</h1><table><tr><th>Name</th><th>Default Password</th></tr>", "Default Password")
		pad := strings.Repeat(" ", migration.HeaderWindow)
		err := migration.CheckSecretHeader(migration.SourceHTML, []byte(("<style>" + pad)[:migration.HeaderWindow]))
		if !errors.Is(err, migration.ErrInvalid) { // the table starts past the window
			t.Errorf("table past the window: err = %v, want ErrInvalid", err)
		}
	})
	t.Run("refusal_label_is_normalised", func(t *testing.T) {
		err := migration.CheckSecretHeader(migration.SourceCSV, []byte("Name,  LAPS_Password \n"))
		var sc *migration.SecretColumnError
		if !errors.As(err, &sc) || sc.Label() != "laps password" {
			t.Fatalf("err = %v label = %q", err, sc)
		}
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
