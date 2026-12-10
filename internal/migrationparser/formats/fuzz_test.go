package formats

import (
	"errors"
	"testing"

	"github.com/skenzeriq/activediq/internal/migrationparser"
)

// fuzz holds every input to the same property: no panic, the file is read or refused with a typed
// refusal inside its bounds, and every record emitted passes the host's schema (run checks that).
func fuzz(f *testing.F, kind string, seeds ...[]byte) {
	for _, s := range seeds {
		f.Add(s)
	}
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
	fuzz(f, "csv", []byte("Title\nName,Script\n\"=1+1\",x\n"), []byte("Name;Password\r\na;b\r\n"), utf16le("Name\tMail\r\nZoë\tz\r\n"), []byte("\"open"))
}

func FuzzParseXLSX(f *testing.F) {
	f.Add(book(sheet(inline("Name", "Script"), inline("a", "b"), `<row r="9"><c r="C9" t="s"><v>0</v></c></row>`)))
	f.Add(raw("xl/a.xml", []byte("<a/>"), 9))
	fuzz(f, "xlsx", book(sheet(inline("Name")), part{"xl/sharedStrings.xml", `<sst><si><r><t>a</t></r></si></sst>`}), book(`<!DOCTYPE x><a/>`))
}

func FuzzParseHTML(f *testing.F) {
	fuzz(f, "html", []byte("<!DOCTYPE html><table><tr><th>Name<th>Script</tr><tr><td>a<table><tr><td>b</table><td>&lt;</table>"),
		[]byte("<meta charset=windows-1252><table><tr><td>\x80<br/><p><p></table></table>"), []byte("<script><table></script><td>"))
}
