// Package poc1fixtures holds only the tests of the POC #1 CSV fixtures in lab/e2e/fixtures.
package poc1fixtures

import (
	"bytes"
	"encoding/csv"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/skenzeriq/activediq/internal/migrationparser/formats"
	"github.com/skenzeriq/activediq/internal/migrationparser/wire"
)

// maxRunPrefix is the longest run-id prefix the harness may add: logons stay within 20 characters.
const maxRunPrefix = 4

func read(t *testing.T, name string) (head []string, rows [][]string, raw []byte) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "fixtures", name))
	if err != nil {
		t.Fatal(err)
	}
	all, err := csv.NewReader(bytes.NewReader(raw)).ReadAll()
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return all[0], all[1:], raw
}

func col(t *testing.T, head []string, name string) int {
	t.Helper()
	for i, h := range head {
		if h == name {
			return i
		}
	}
	t.Fatalf("no column %q in %v", name, head)
	return -1
}

func TestFixturesShape(t *testing.T) {
	for name, want := range map[string]int{"poc1-20-users.csv": 20, "poc1-below-threshold-5.csv": 5} {
		t.Run(name, func(t *testing.T) {
			head, rows, raw := read(t, name)
			if !utf8.Valid(raw) || bytes.HasPrefix(raw, []byte{0xEF, 0xBB, 0xBF}) {
				t.Fatal("fixture must be plain UTF-8 without a BOM")
			}
			if len(rows) != want {
				t.Fatalf("rows = %d, want %d", len(rows), want)
			}
			for _, h := range head {
				l := strings.ToLower(h)
				for _, bad := range []string{"pass", "pwd", "secret", "memberof"} {
					if strings.Contains(l, bad) {
						t.Errorf("column %q is forbidden (%s)", h, bad)
					}
				}
			}
			sam, dn, seen := col(t, head, "sAMAccountName"), col(t, head, "displayName"), map[string]bool{}
			for i, r := range rows {
				if len(r) != len(head) {
					t.Fatalf("row %d has %d cells, want %d", i+1, len(r), len(head))
				}
				if n := len([]rune(r[sam])); n == 0 || n+maxRunPrefix > 20 {
					t.Errorf("row %d logon %q: %d chars + %d prefix exceeds 20", i+1, r[sam], n, maxRunPrefix)
				}
				if seen[strings.ToLower(r[sam])] || seen[strings.ToLower(r[dn])] {
					t.Errorf("row %d repeats a logon or display name", i+1)
				}
				seen[strings.ToLower(r[sam])], seen[strings.ToLower(r[dn])] = true, true
				for _, c := range r {
					if inj(c) {
						t.Errorf("row %d: cell %q starts like a spreadsheet formula", i+1, c)
					}
					if strings.ContainsAny(c, "\x00\r\n\t") {
						t.Errorf("row %d: control character in %q", i+1, c)
					}
				}
			}
		})
	}
}

// inj reports a cell a spreadsheet would run as a formula (CSV injection): a leading = + - @ tab or CR.
func inj(c string) bool { return c != "" && strings.ContainsRune("=+-@\t\r", rune(c[0])) }

func TestInjectionDetector(t *testing.T) {
	for _, c := range []string{"=1+1", "+cmd", "-2", "@SUM(A1)", "\tx"} {
		if !inj(c) {
			t.Errorf("%q not flagged", c)
		}
	}
	if inj("Amara Nwosu") || inj("") {
		t.Error("clean cell flagged")
	}
}

func TestFiveRowFileIsTheFirstFiveOfTwenty(t *testing.T) {
	_, five, _ := read(t, "poc1-below-threshold-5.csv")
	_, twenty, _ := read(t, "poc1-20-users.csv")
	for i := range five {
		if strings.Join(five[i], "|") != strings.Join(twenty[i], "|") {
			t.Errorf("row %d differs", i+1)
		}
	}
}

// TestMigrationCSVParserKeepsUnicode feeds the file to the ADMP-migration CSV tokenizer, the only CSV parser
// on main. It is NOT the bulk-import parser (M2b-F5 S11, not on main): this proves only that accents, CJK
// and a typographic apostrophe survive a real RFC 4180 reader here. Whether the bulk parser accepts them
// stays unverified until it lands.
func TestMigrationCSVParserKeepsUnicode(t *testing.T) {
	_, _, raw := read(t, "poc1-20-users.csv")
	job := wire.Job{Secrets: wire.Secrets{Attrs: []string{"unicodePwd"}, Labels: []string{"password"}}}
	n := 0
	err := formats.All()["csv"](bytes.NewReader(raw), job, func(wire.Record) error { n++; return nil })
	if err != nil {
		t.Fatalf("parser refused the fixture: %v", err)
	}
	if n == 0 {
		t.Fatal("parser emitted nothing")
	}
}
