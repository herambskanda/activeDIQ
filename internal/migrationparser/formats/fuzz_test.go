package formats

import (
	"errors"
	"testing"

	"github.com/skenzeriq/activediq/internal/migrationparser"
)

// fuzzOne holds every input to the same property: no panic, the file is read or refused with a typed
// refusal inside its bounds, and every record emitted passes the host's schema (run checks that). Each
// target seeds itself with f.Add: fitness-migration-parser MZ1 asks for that.
func fuzzOne(f *testing.F, kind string) {
	f.Fuzz(func(t *testing.T, in []byte) {
		_, err := run(kind, in)
		if err == nil {
			return
		}
		var rej *migrationparser.Rejected
		if !errors.As(err, &rej) || !rej.Where.Valid() {
			t.Fatalf("not a typed refusal: %v", err)
		}
	})
}

func FuzzParseCSV(f *testing.F) {
	f.Add([]byte("Title\nName,Script\n\"=1+1\",x\n"))
	f.Add([]byte("Name;Password\r\na;b\r\n"))
	f.Add(utf16le("Name\tMail\r\nZo\u00eb\tz\r\n"))
	f.Add([]byte("\"open"))
	fuzzOne(f, "csv")
}

func FuzzParseXLSX(f *testing.F) {
	f.Add(book(sheet(inline("Name", "Script"), inline("a", "b"), `<row r="9"><c r="C9" t="s"><v>0</v></c></row>`)))
	f.Add(book(sheet(inline("Name")), part{"xl/sharedStrings.xml", `<sst><si><r><t>a</t></r></si></sst>`}))
	f.Add(book(`<!DOCTYPE x><a/>`))
	f.Add(raw("xl/a.xml", []byte("<a/>"), 9))
	fuzzOne(f, "xlsx")
}

func FuzzParseHTML(f *testing.F) {
	f.Add([]byte("<!DOCTYPE html><table><tr><th>Name<th>Script</tr><tr><td>a<table><tr><td>b</table><td>&lt;</table>"))
	f.Add([]byte("<meta charset=windows-1252><table><tr><td>\x80<br/><p><p></table></table>"))
	f.Add([]byte("<script><table></script><td>"))
	fuzzOne(f, "html")
}
