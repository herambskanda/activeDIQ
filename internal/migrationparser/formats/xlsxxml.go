package formats

// This is the one file of the parser tree that may import encoding/xml
// (tools/fitness/connectorrepl/xmlusers.txt, connector-contract RX1). It only reads: it drives
// Decoder.Token itself, refuses every directive (DOCTYPE), counts depth and bounds each token. Formulas,
// external links and DDE are never looked at: only cached values and shared strings are read.

import (
	"encoding/xml"
	"errors"
	"io"
	"path"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/skenzeriq/activediq/internal/migrationparser"
	"github.com/skenzeriq/activediq/internal/migrationparser/wire"
)

// maxTokenBytes bounds what the decoder may buffer for one token.
const maxTokenBytes = 1 << 20

type bounded struct {
	r    io.Reader
	left int
}

func (b *bounded) Read(p []byte) (int, error) {
	if b.left <= 0 {
		return 0, reject("cell_too_long")
	}
	n, err := b.r.Read(p[:min(len(p), b.left)])
	b.left -= n
	return n, err
}

// walk calls fn for every start, end and text token of one XML part.
func walk(r io.Reader, fn func(xml.Token) error) error {
	b := &bounded{r: r}
	d := xml.NewDecoder(b)
	depth := 0
	for {
		b.left = maxTokenBytes
		tok, err := d.Token()
		if err != nil {
			var rej *migrationparser.Rejected
			switch {
			case errors.Is(err, io.EOF) && depth == 0:
				return nil
			case errors.As(err, &rej):
				return rej
			}
			return reject("xlsx_malformed") // the decoder's message may quote the file
		}
		switch tok.(type) {
		case xml.Directive:
			return reject("doctype_refused")
		case xml.StartElement:
			if depth++; depth > maxDepth {
				return reject("nesting_too_deep")
			}
		case xml.EndElement:
			depth--
		}
		if fn != nil {
			if err := fn(tok); err != nil {
				return err
			}
		}
	}
}

func attr(e xml.StartElement, name string) string {
	for _, a := range e.Attr {
		if a.Name.Local == name {
			return a.Value
		}
	}
	return ""
}

func (a *archive) walkPart(name string, required bool, fn func(xml.Token) error) error {
	r, ok, err := a.part(name)
	if err != nil {
		return err
	}
	if !ok {
		if required {
			return reject("xlsx_malformed")
		}
		return nil
	}
	return walk(r, fn)
}

// checkParts walks every XML part, used or not, so that a DOCTYPE anywhere refuses the file.
func (a *archive) checkParts() error {
	for _, name := range a.names {
		switch path.Ext(name) {
		case ".xml", ".rels", ".vml":
			if err := a.walkPart(name, true, nil); err != nil {
				return err
			}
		}
	}
	return a.walkPart("[Content_Types].xml", true, func(t xml.Token) error {
		if e, ok := t.(xml.StartElement); ok {
			ct := strings.ToLower(attr(e, "ContentType"))
			if strings.Contains(ct, "macroenabled") || strings.Contains(ct, "vbaproject") {
				return reject("xlsm_refused")
			}
		}
		return nil
	})
}

// sheets returns the worksheet parts in workbook order. An external relationship is never followed.
func (a *archive) sheets() ([]string, error) {
	targets := map[string]string{}
	if err := a.walkPart("xl/_rels/workbook.xml.rels", true, func(t xml.Token) error {
		e, ok := t.(xml.StartElement)
		if !ok || e.Name.Local != "Relationship" || attr(e, "TargetMode") == "External" || !strings.HasSuffix(attr(e, "Type"), "/worksheet") {
			return nil
		}
		target := attr(e, "Target")
		if abs, ok := strings.CutPrefix(target, "/"); ok {
			target = abs
		} else {
			target = path.Join("xl", target)
		}
		targets[attr(e, "Id")] = target
		return nil
	}); err != nil {
		return nil, err
	}
	var out []string
	if err := a.walkPart("xl/workbook.xml", true, func(t xml.Token) error {
		if e, ok := t.(xml.StartElement); ok && e.Name.Local == "sheet" {
			target, ok := targets[attr(e, "id")]
			// A part listed twice would be read again for each entry, outside the expansion cap.
			if !ok || slices.Contains(out, target) {
				return reject("xlsx_malformed")
			}
			out = append(out, target)
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, reject("xlsx_malformed")
	}
	return out, nil
}

// text collects the text of the <t> elements of one string item or inline string, without phonetic runs.
type text struct {
	b          []byte
	chars      int
	inT, inRPh bool
}

func (x *text) token(t xml.Token) error {
	switch e := t.(type) {
	case xml.StartElement:
		x.inT = x.inT || e.Name.Local == "t"
		x.inRPh = x.inRPh || e.Name.Local == "rPh"
	case xml.EndElement:
		x.inT = x.inT && e.Name.Local != "t"
		x.inRPh = x.inRPh && e.Name.Local != "rPh"
	case xml.CharData:
		if x.inT && !x.inRPh {
			return x.add(e)
		}
	}
	return nil
}

func (x *text) add(b []byte) error {
	if x.chars += utf8.RuneCount(b); x.chars > maxCellChars {
		return reject("cell_too_long")
	}
	for _, c := range b {
		if c < 0x20 && c != '\t' && c != '\r' && c != '\n' {
			return reject("control_character")
		}
	}
	x.b = append(x.b, b...)
	return nil
}

func (x *text) take() string {
	s := string(x.b)
	x.b, x.chars, x.inT, x.inRPh = x.b[:0], 0, false, false
	return s
}

func (a *archive) sharedStrings() ([]string, error) {
	var out []string
	var cur text
	in := false
	err := a.walkPart("xl/sharedStrings.xml", false, func(t xml.Token) error {
		switch e := t.(type) {
		case xml.StartElement:
			if e.Name.Local == "si" {
				in = true
			}
		case xml.EndElement:
			if e.Name.Local == "si" {
				if len(out) >= maxTotalCells {
					return reject("too_many_cells")
				}
				out, in = append(out, cur.take()), false
				return nil
			}
		}
		if in {
			return cur.token(t)
		}
		return nil
	})
	return out, err
}

// column returns the 1-based column of a cell reference such as "AB12", or 0 when it has none.
func column(ref string) (int, error) {
	n := 0
	for i := 0; i < len(ref) && ref[i] >= 'A' && ref[i] <= 'Z'; i++ {
		if n = n*26 + int(ref[i]-'A') + 1; n > maxColumns {
			return 0, reject("too_many_columns")
		}
	}
	return n, nil
}

// readSheet gives t every row of one worksheet.
func (a *archive) readSheet(name string, shared []string, t *table) error {
	var cells []string
	var value text
	number, size, col := 0, 0, 0
	cellType := ""
	inCell, inValue, inInline := false, false, false
	err := a.walkPart(name, true, func(tok xml.Token) error {
		switch e := tok.(type) {
		case xml.StartElement:
			switch e.Name.Local {
			case "row":
				next := number + 1
				if r := attr(e, "r"); r != "" {
					v, err := strconv.Atoi(r)
					if err != nil || v < next {
						return rejectAt("xlsx_malformed", t.where(next, 0))
					}
					next = v
				}
				if number = next; number > maxRows+headerWindow+1 {
					return rejectAt("too_many_rows", t.where(number, 0))
				}
				cells, size = nil, 0
			case "c":
				n, err := column(attr(e, "r"))
				if err != nil {
					return rejectAt("too_many_columns", t.where(number, 0))
				}
				if n == 0 {
					n = len(cells) + 1
				}
				if n > maxColumns {
					return rejectAt("too_many_columns", t.where(number, n))
				}
				if n <= len(cells) {
					return rejectAt("xlsx_malformed", t.where(number, n))
				}
				col, cellType, inCell = n, attr(e, "t"), true
			case "v":
				inValue = inCell
			case "is":
				inInline = inCell
			}
		case xml.CharData:
			if inValue {
				if err := value.add(e); err != nil {
					return err
				}
				return nil
			}
		case xml.EndElement:
			switch e.Name.Local {
			case "v":
				inValue = false
			case "is":
				inInline = false
			case "c":
				v := value.take()
				if cellType == "s" && v != "" {
					i, err := strconv.Atoi(v)
					if err != nil || i < 0 || i >= len(shared) {
						return rejectAt("xlsx_malformed", t.where(number, col))
					}
					v = shared[i]
				}
				// A shared string used by many cells costs memory once per use, so the row is bounded here.
				if size += len(v); size > maxRowBytes {
					return rejectAt("row_too_large", t.where(number, col))
				}
				for len(cells) < col-1 {
					cells = append(cells, "")
				}
				cells, inCell = append(cells, v), false
			case "row":
				return t.add(row{n: number, cells: cells})
			}
		}
		if inInline {
			return value.token(tok)
		}
		return nil
	})
	if err != nil {
		var rej *migrationparser.Rejected
		if errors.As(err, &rej) && rej.Where == (wire.Location{}) {
			return rejectAt(rej.Code, t.where(number, col))
		}
		return err
	}
	return t.end()
}

// parseXLSX reads an XLSX workbook. Every sheet passes the secret-column check and the limits before the
// first record is emitted, so no row of a refused workbook reaches the server.
func parseXLSX(r io.Reader, s *sink) error {
	a, err := openArchive(r)
	if err != nil {
		return err
	}
	if err := a.checkParts(); err != nil {
		return err
	}
	sheets, err := a.sheets()
	if err != nil {
		return err
	}
	shared, err := a.sharedStrings()
	if err != nil {
		return err
	}
	for _, checkOnly := range []bool{true, false} {
		s.cells, s.tables, s.seen = 0, 0, false
		for _, name := range sheets {
			if err := a.readSheet(name, shared, s.table(checkOnly)); err != nil {
				return err
			}
		}
	}
	return nil
}
