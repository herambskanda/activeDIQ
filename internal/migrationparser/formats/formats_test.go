// The fixtures here are made up. They are shaped like a report export (a title, a header row, data rows)
// and do not claim to match a real ADMP export.
package formats

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"runtime"
	"strings"
	"testing"
	"unicode/utf16"

	"compress/flate"

	"github.com/skenzeriq/activediq/internal/migrationparser"
	"github.com/skenzeriq/activediq/internal/migrationparser/wire"
)

var job = wire.Job{Secrets: wire.Secrets{Attrs: []string{"unicodePwd", "ms-Mcs-AdmPwd"}, Labels: []string{"laps password", "password", "recovery password"}}}

func run(kind string, in []byte) ([]wire.Record, error) {
	var out []wire.Record
	err := All()[kind](bytes.NewReader(in), job, func(r wire.Record) error {
		// Every record a parser emits must pass the host's schema.
		p, err := wire.Encode(r)
		if err != nil {
			return err
		}
		if _, err := wire.DecodeRecord(p); err != nil {
			return fmt.Errorf("record %q: %w", r.Ref, err)
		}
		out = append(out, r)
		return nil
	})
	return out, err
}

func names(rs []wire.Record) string {
	var n []string
	for _, r := range rs {
		n = append(n, r.Name)
	}
	return strings.Join(n, "|")
}

func refused(t *testing.T, kind string, in []byte, code string) wire.Location {
	t.Helper()
	_, err := run(kind, in)
	var rej *migrationparser.Rejected
	if !errors.As(err, &rej) || rej.Code != code {
		t.Fatalf("%s: err = %v, want %s", kind, err, code)
	}
	if !rej.Where.Valid() {
		t.Fatalf("location outside its bounds: %+v", rej.Where)
	}
	return rej.Where
}

type part struct{ name, body string }

func zipOf(parts ...part) []byte {
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for _, p := range parts {
		f, err := w.CreateHeader(&zip.FileHeader{Name: p.name, Method: zip.Deflate})
		if err != nil {
			panic(err)
		}
		_, _ = io.WriteString(f, p.body)
	}
	if err := w.Close(); err != nil {
		panic(err)
	}
	return b.Bytes()
}

const (
	contentTypes = `<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="xml" ContentType="application/xml"/></Types>`
	workbook     = `<?xml version="1.0"?><workbook xmlns:r="r"><sheets><sheet name="Reports" sheetId="1" r:id="rId1"/></sheets></workbook>`
	workbookRels = `<?xml version="1.0"?><Relationships><Relationship Id="rId1" Type="http://x/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>`
)

func sheet(rows ...string) string {
	return `<?xml version="1.0"?><worksheet><sheetData>` + strings.Join(rows, "") + `</sheetData></worksheet>`
}

// inline is a row of inline strings.
func inline(cells ...string) string {
	var b strings.Builder
	b.WriteString("<row>")
	for _, c := range cells {
		b.WriteString(`<c t="inlineStr"><is><t xml:space="preserve">`)
		b.WriteString(strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(c))
		b.WriteString("</t></is></c>")
	}
	b.WriteString("</row>")
	return b.String()
}

func book(sheetXML string, extra ...part) []byte {
	parts := []part{{"[Content_Types].xml", contentTypes}, {"xl/workbook.xml", workbook}, {"xl/_rels/workbook.xml.rels", workbookRels}, {"xl/worksheets/sheet1.xml", sheetXML}}
	for _, e := range extra {
		replaced := false
		for i := range parts {
			if parts[i].name == e.name {
				parts[i], replaced = e, true
			}
		}
		if !replaced {
			parts = append(parts, e)
		}
	}
	return zipOf(parts...)
}

func utf16le(s string) []byte {
	b := []byte{0xff, 0xfe}
	for _, u := range utf16.Encode([]rune(s)) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	return b
}

const hostile = `=cmd|' /C calc'!A0`

func TestThreeFormatsReadTheSameTable(t *testing.T) {
	long := strings.Repeat("a", 5000)
	csv := "Scheduled reports\r\n\r\nName,Description,Script\r\n\"" + hostile + "\",x,\r\n<script>,\"two\r\nlines\",\r\n" + long + ",y,\r\nPS,,\"Get-ADUser \"\"x\"\"\"\r\n"
	html := "<!DOCTYPE html><html><body><h1>Scheduled reports</h1><table><tr><th>Name<th>Description<th>Script</tr>" +
		"<tr><td>=cmd|&#39; /C calc&#39;!A0<td>x<td></tr><tr><td>&lt;script&gt;</td><td>two<br>lines</td></tr>" +
		"<tr><td><b>" + long + "</b></td></tr><tr><td>PS</td><td></td><td>Get-ADUser &quot;x&quot;</td></tr></table></body></html>"
	xlsx := book(sheet(inline("Scheduled reports"), inline("Name", "Description", "Script"), inline(hostile, "x"),
		inline("<script>", "two lines"), inline(long, "y"), inline("PS", "", `Get-ADUser "x"`)))
	for kind, in := range map[string][]byte{"csv": []byte(csv), "html": []byte(html), "xlsx": xlsx} {
		t.Run(kind, func(t *testing.T) {
			rs, err := run(kind, in)
			if err != nil {
				t.Fatal(err)
			}
			if len(rs) != 4 || rs[0].Name != hostile || rs[1].Name != "<script>" || rs[2].Name != long[:500] || rs[3].Script != `Get-ADUser "x"` {
				t.Fatalf("%d records: %.200q", len(rs), names(rs))
			}
			for _, r := range rs {
				if r.Declared != wire.DeclaredNotSupported || r.Config != nil || r.Grants != nil {
					t.Fatalf("a record claims more than the importer knows: %+v", r)
				}
			}
		})
	}
}

func TestSharedStringsNumbersAndCachedFormulaValues(t *testing.T) {
	shared := part{"xl/sharedStrings.xml", `<sst><si><t>Name</t></si><si><r><t>Al</t></r><r><t>pha</t></r><rPh><t>phonetic</t></rPh></si></sst>`}
	rows := `<row r="1"><c r="A1" t="s"><v>0</v></c><c r="C1" t="s"><v>0</v></c></row>` +
		`<row r="3"><c r="A3" t="s"><v>1</v></c></row><row r="4"><c r="C4"><f>1+HYPERLINK("http://example.com")</f><v>42</v></c></row>`
	rs, err := run("xlsx", book(sheet(rows), shared))
	if err != nil || names(rs) != "Alpha|42" || rs[1].Ref != "t1r4" {
		t.Fatalf("%q %v", names(rs), err)
	}
	refused(t, "xlsx", book(sheet(`<row><c t="s"><v>7</v></c></row>`), shared), "xlsx_malformed")
}

func TestSheetPartListedTwiceIsRefused(t *testing.T) {
	start := strings.Index(workbook, "<sheet ")
	end := start + strings.Index(workbook[start:], "/>") + 2
	twice := part{"xl/workbook.xml", workbook[:end] + workbook[start:end] + workbook[end:]}
	refused(t, "xlsx", book(sheet(inline("Name"), inline("Alpha")), twice), "xlsx_malformed")
}

func TestExternalLinkAndDDEAreNeverResolved(t *testing.T) {
	link := part{"xl/externalLinks/externalLink1.xml", `<externalLink><ddeLink ddeService="cmd" ddeTopic="/C calc"/></externalLink>`}
	rels := part{"xl/_rels/workbook.xml.rels", strings.Replace(workbookRels, "</Relationships>",
		`<Relationship Id="rId9" Type="http://x/relationships/worksheet" Target="http://example.com/s.xml" TargetMode="External"/></Relationships>`, 1)}
	rs, err := run("xlsx", book(sheet(inline("Name"), `<row><c><f>cmd|'/C calc'!A0</f><v>0</v></c></row>`), link, rels))
	if err != nil || names(rs) != "0" {
		t.Fatalf("xlsx_external_link_not_fetched: %q %v", names(rs), err)
	}
}

func TestMacroWorkbookIsRefused(t *testing.T) {
	ct := part{"[Content_Types].xml", `<Types><Override PartName="/xl/workbook.xml" ContentType="application/vnd.ms-excel.sheet.macroEnabled.main+xml"/></Types>`}
	refused(t, "xlsx", book(sheet(inline("Name")), ct), "xlsm_refused")
	refused(t, "xlsx", book(sheet(inline("Name")), part{"xl/vbaProject.bin", "x"}), "xlsm_refused")
}

// AC-01: any DOCTYPE with a declaration aborts, in a used or unused part and in HTML. Nothing is read from
// outside: the parsers have no code that could.
func TestDoctypeIsRefused(t *testing.T) {
	dtd := `<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]>`
	refused(t, "xlsx", book(dtd+`<worksheet/>`), "doctype_refused")
	refused(t, "xlsx", book(sheet(inline("Name")), part{"docProps/app.xml", dtd + `<a/>`}), "doctype_refused")
	refused(t, "xlsx", book(sheet(inline("Name")), part{"xl/sharedStrings.xml", dtd + `<sst/>`}), "doctype_refused")
	refused(t, "html", []byte(`<!DOCTYPE html [<!ENTITY e SYSTEM "file:///etc/passwd">]><table><tr><td>&e;</td></tr></table>`), "doctype_refused")
	refused(t, "html", []byte(`<!DOCTYPE html SYSTEM "http://example.com/x.dtd"><table></table>`), "doctype_refused")
}

// AC-02.
func TestHostileArchiveEntries(t *testing.T) {
	for name, code := range map[string]string{
		"../x": "zip_entry_name", "/etc/x": "zip_entry_name", `C:\x`: "zip_entry_name", `a\b`: "zip_entry_name",
		"a/../b": "zip_entry_name", "xl/a:stream": "zip_entry_name", "xl/NUL.xml": "zip_entry_name", "a//b": "zip_entry_name",
		"xl/inner.zip": "zip_nested_archive", "xl/other.xlsx": "zip_nested_archive",
	} {
		w := refused(t, "xlsx", book(sheet(inline("Name")), part{name, "x"}), code)
		if w.Entry == "" {
			t.Errorf("%q: the entry is not named", name)
		}
	}
	refused(t, "xlsx", book(sheet(inline("Name")), part{"xl/media/a.bin", "PK\x03\x04"}), "zip_nested_archive")
	refused(t, "xlsx", zipOf(part{"a.xml", "<a/>"}, part{"A.XML", "<a/>"}), "zip_duplicate_entry")
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	h := &zip.FileHeader{Name: "xl/link"}
	h.SetMode(0o777 | 1<<27) // fs.ModeSymlink
	f, _ := w.CreateHeader(h)
	_, _ = io.WriteString(f, "/etc/passwd")
	_ = w.Close()
	refused(t, "xlsx", b.Bytes(), "zip_link")
	if w := refused(t, "xlsx", book(sheet(inline("Name")), part{"x\n/../y", "x"}), "zip_entry_name"); strings.Contains(w.Entry, "\n") {
		t.Errorf("entry not encoded: %q", w.Entry)
	}
	refused(t, "xlsx", []byte("not a zip"), "xlsx_malformed")
}

// raw writes one entry with the sizes the directory is to declare.
func raw(name string, content []byte, declaredSize uint64) []byte {
	var comp bytes.Buffer
	fw, _ := flate.NewWriter(&comp, flate.BestCompression)
	_, _ = fw.Write(content)
	_ = fw.Close()
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	f, _ := w.CreateRaw(&zip.FileHeader{Name: name, Method: zip.Deflate, CRC32: crc32.ChecksumIEEE(content), CompressedSize64: uint64(comp.Len()), UncompressedSize64: declaredSize})
	_, _ = f.Write(comp.Bytes())
	_ = w.Close()
	return b.Bytes()
}

// AC-03: the archive is judged on what it really produces.
func TestBombsAndLyingSizes(t *testing.T) {
	zeros := make([]byte, 8<<20)
	for _, declared := range []uint64{uint64(len(zeros)), 10} {
		refused(t, "xlsx", raw("xl/a.bin", zeros, declared), "zip_ratio")
	}
	small := []byte("<a>honest content</a>")
	refused(t, "xlsx", raw("xl/a.xml", small, uint64(len(small))+1000), "zip_size_mismatch")
	refused(t, "xlsx", raw("xl/a.xml", small, 3), "zip_size_mismatch")
	var many []part
	for i := range maxEntries + 1 {
		many = append(many, part{fmt.Sprintf("p%d", i), ""})
	}
	refused(t, "xlsx", zipOf(many...), "zip_too_many_entries")
}

// AC-04: each cap, at the limit and one past it, with the location.
func TestCaps(t *testing.T) {
	cols := func(n int) string { return strings.TrimSuffix(strings.Repeat("c,", n), ",") }
	if _, err := run("csv", []byte("Name\n"+strings.Repeat("x", maxCellChars)+"\n")); err != nil {
		t.Fatalf("cell at the limit: %v", err)
	}
	if w := refused(t, "csv", []byte("Name\n"+strings.Repeat("x", maxCellChars+1)+"\n"), "cell_too_long"); w.Row != 2 || w.Column != 1 {
		t.Fatalf("%+v", w)
	}
	if _, err := run("csv", []byte(cols(maxColumns)+"\n")); err != nil {
		t.Fatalf("columns at the limit: %v", err)
	}
	refused(t, "csv", []byte(cols(maxColumns+1)+"\n"), "too_many_columns")
	refused(t, "csv", []byte(strings.Repeat(strings.Repeat("y", 30_000)+",", 40)+"\n"), "row_too_large")
	if w := refused(t, "csv", []byte("Name\n"+strings.Repeat("x\n", maxRows+1)), "too_many_rows"); w.Row != maxRows+2 {
		t.Fatalf("%+v", w)
	}
	refused(t, "csv", []byte(strings.Repeat(cols(1000)+"\n", maxTotalCells/1000+1)), "too_many_cells")
	deep := func(n int) []byte { return []byte(strings.Repeat("<div>", n) + "<table><tr><td>a</table>") }
	if _, err := run("html", deep(maxDepth-3)); err != nil {
		t.Fatalf("depth at the limit: %v", err)
	}
	refused(t, "html", deep(maxDepth+1), "nesting_too_deep")
	refused(t, "xlsx", book(strings.Repeat("<a>", 65)+strings.Repeat("</a>", 65)), "nesting_too_deep")
	refused(t, "xlsx", book(sheet(inline(strings.Repeat("x", maxCellChars+1)))), "cell_too_long")
	refused(t, "xlsx", book(sheet(`<row><c><v>`+strings.Repeat("1", 2<<20)+`</v></c></row>`), part{"docProps/pad.bin", incompressible(64 << 10)}), "zip_ratio")
	refused(t, "xlsx", book(sheet(`<row><c r="AMK1"><v>1</v></c></row>`)), "too_many_columns")
	refused(t, "xlsx", book(sheet(`<row r="1000052"><c><v>1</v></c></row>`)), "too_many_rows")
	refused(t, "html", []byte("<table><tr><td>"+strings.Repeat("x", maxCellChars+1)+"</table>"), "cell_too_long")
	refused(t, "html", []byte("<table><tr>"+strings.Repeat("<td>", maxColumns+1)+"</table>"), "too_many_columns")
}

func incompressible(n int) string {
	b := make([]byte, n)
	x := uint32(1)
	for i := range b {
		x ^= x << 13
		x ^= x >> 17
		x ^= x << 5
		b[i] = byte(x)
	}
	return string(b)
}

// AC-06a.
func TestEncodings(t *testing.T) {
	rs, err := run("csv", utf16le("Name\tDescription\r\nZo\u00eb \U0001F600\tx\r\n"))
	if err != nil || names(rs) != "Zo\u00eb \U0001F600" {
		t.Fatalf("utf16_bom_csv_parses: %q %v", names(rs), err)
	}
	rs, err = run("csv", []byte("\ufeffName;Mail\nA;b\n"))
	if err != nil || names(rs) != "A" {
		t.Fatalf("utf-8 BOM and semicolon: %q %v", names(rs), err)
	}
	rs, err = run("html", []byte("<meta charset=\"windows-1252\"><table><tr><th>Name</th></tr><tr><td>Zo\xeb \x80</td></tr></table>"))
	if err != nil || names(rs) != "Zo\u00eb \u20ac" {
		t.Fatalf("windows-1252: %q %v", names(rs), err)
	}
	for kind, in := range map[string]string{"csv": "Name\nZo\xeb\n", "html": "<table><tr><td>\xc3\x28</td></tr></table>"} {
		refused(t, kind, []byte(in), "invalid_encoding")
	}
	refused(t, "csv", []byte("Name\na\x00b\n"), "control_character")
	refused(t, "csv", []byte("Name\na\x1bb\n"), "control_character")
	refused(t, "csv", []byte{0xff, 0xfe, 'a', 0, 0x00, 0xd8}, "invalid_encoding")
	refused(t, "html", []byte(`<meta charset="shift_jis">`), "unsupported_encoding")
}

// The HTML tokenizer stays linear on input built to make a tree builder quadratic.
func TestHTMLQuadraticInput(t *testing.T) {
	in := "<!DOCTYPE html><table><tr><td>" + strings.Repeat("<p></p></nothing><!-- -->", 200_000) + "a</table>"
	rs, err := run("html", []byte(in))
	if err != nil || names(rs) != "" && names(rs) != "a" {
		t.Fatalf("%q %v", names(rs), err)
	}
}

// §6.4a: the parser refuses a secret column wherever it is, and an XLSX emits no row at all when any of
// its sheets has one.
func TestSecretColumns(t *testing.T) {
	two := part{"xl/workbook.xml", strings.Replace(workbook, "</sheets>", `<sheet name="b" r:id="rId2"/></sheets>`, 1)}
	rels := part{"xl/_rels/workbook.xml.rels", strings.Replace(workbookRels, "</Relationships>", `<Relationship Id="rId2" Type="http://x/relationships/worksheet" Target="worksheets/sheet2.xml"/></Relationships>`, 1)}
	in := book(sheet(inline("Name"), inline("PC1")), two, rels, part{"xl/worksheets/sheet2.xml", sheet(inline("Computers"), inline("Computer Name", "LAPS_Password"), inline("PC1", "Hunter2!"))})
	n := 0
	err := All()["xlsx"](bytes.NewReader(in), job, func(wire.Record) error { n++; return nil })
	var rej *migrationparser.Rejected
	if !errors.As(err, &rej) || rej.Code != "secret_column" || n != 0 {
		t.Fatalf("%v, %d records", err, n)
	}
	if rej.Where.Sheet != 2 || rej.Where.Column != 2 || rej.Where.Label != "laps password" || strings.Contains(fmt.Sprint(rej.Where), "Hunter") {
		t.Fatalf("%+v", rej.Where)
	}
	refused(t, "csv", []byte("Name,ms-Mcs-AdmPwd\nPC1,x\n"), "secret_column")
	refused(t, "html", []byte("<table><tr><th>Name</tr><tr><td>a</tr><tr><th>Password</tr></table>"), "secret_column")
	// A data value that merely reads like a label is not a header.
	if _, err := run("csv", []byte("Name,Description\nA,password\n")); err != nil {
		t.Fatalf("data value: %v", err)
	}
	if err := All()["csv"](strings.NewReader("Name\n"), wire.Job{}, nil); err == nil {
		t.Fatal("a job without the secret list was parsed")
	}
}

func TestEmptyAndPartial(t *testing.T) {
	for kind, in := range map[string][]byte{"csv": []byte("\n\n"), "html": []byte("<html></html>"), "xlsx": book(sheet())} {
		refused(t, kind, in, "empty_file")
	}
	if rs, err := run("csv", []byte("Name,Mail\n")); err != nil || len(rs) != 0 {
		t.Fatalf("header only: %v %v", rs, err)
	}
	// Records come before the fault: the host discards them with the job.
	rs, err := run("csv", []byte("Name,Mail\n"+strings.Repeat("a,b\n", 60)+"\"open"))
	if err == nil || len(rs) == 0 {
		t.Fatalf("partial: %d %v", len(rs), err)
	}
	refused(t, "csv", []byte("Name\n\"a\"b\n"), "csv_malformed")
}

// AC-25, 1M-row half: the CSV parser streams, so its live heap does not grow with the row count.
func TestMillionRowsStreams(t *testing.T) {
	if testing.Short() {
		t.Skip("short")
	}
	peak := func(rows, width int) (uint64, int) {
		line := "u," + strings.Repeat("x", width) + "\n"
		src := io.MultiReader(strings.NewReader("Name,Description\n"), &repeat{line: line, left: rows})
		var top uint64
		n := 0
		err := All()["csv"](src, job, func(wire.Record) error {
			if n++; n%(rows/20) == 0 {
				runtime.GC()
				var m runtime.MemStats
				runtime.ReadMemStats(&m)
				top = max(top, m.HeapAlloc)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return top, n
	}
	a, n := peak(1_000_000, 100)
	b, _ := peak(100_000, 100)
	if n != 1_000_000 || a > b+8<<20 {
		t.Fatalf("%d rows, heap %d at 1M rows against %d at 100k", n, a, b)
	}
	t.Logf("live heap: %d KiB at 1M rows, %d KiB at 100k rows", a>>10, b>>10)
}

type repeat struct {
	line string
	rest string
	left int
}

func (r *repeat) Read(p []byte) (int, error) {
	if r.rest == "" {
		if r.left == 0 {
			return 0, io.EOF
		}
		r.rest, r.left = r.line, r.left-1
	}
	n := copy(p, r.rest)
	r.rest = r.rest[n:]
	return n, nil
}
