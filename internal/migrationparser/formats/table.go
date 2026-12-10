package formats

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/skenzeriq/activediq/internal/migrationparser/wire"
)

// headerWindow is how many non-empty rows may precede the end of the header search: title lines above the
// header are skipped.
const headerWindow = 50

// table turns the rows of one sheet, CSV file or HTML table into records. The rows of all three formats
// go through it, so header detection, the secret-column check and the limits are one piece of code.
type table struct {
	s         *sink
	index     int  // 1-based, in file order
	checkOnly bool // run the checks and emit nothing

	width    int // widest row so far
	buffered []row
	header   []string // nil until chosen
	rows     int      // data rows
	nameCol  int
	script   int
}

type row struct {
	n     int // 1-based row number in the source
	cells []string
	th    []bool // HTML header cells; nil elsewhere
}

func (s *sink) table(checkOnly bool) *table {
	s.tables++
	return &table{s: s, index: s.tables, checkOnly: checkOnly}
}

func (t *table) where(row, column int) wire.Location {
	return wire.Location{Sheet: t.index, Row: row, Column: column}
}

// add takes one row. The caller keeps no reference to the slices.
func (t *table) add(r row) error {
	if len(r.cells) > maxColumns {
		return rejectAt("too_many_columns", t.where(r.n, 0))
	}
	if t.s.cells += len(r.cells); t.s.cells > maxTotalCells {
		return rejectAt("too_many_cells", t.where(r.n, 0))
	}
	size, anchor, empty := 0, false, true
	for i, c := range r.cells {
		if size += len(c); size > maxRowBytes {
			return rejectAt("row_too_large", t.where(r.n, i+1))
		}
		if len(c) > maxCellChars && utf8.RuneCountInString(c) > maxCellChars {
			return rejectAt("cell_too_long", t.where(r.n, i+1))
		}
		empty = empty && strings.TrimSpace(c) == ""
		anchor = anchor || len(c) <= 64 && wire.HeaderAnchor(c)
	}
	if empty {
		return nil
	}
	// A row may be the header when it is the first, wider than every earlier one, holds a header anchor
	// or belongs to a single-column table. Checking too many only refuses more.
	candidate := !t.s.seen || len(r.cells) > t.width || anchor || t.width < 2
	t.s.seen = true
	t.width = max(t.width, len(r.cells))
	for i, c := range r.cells {
		if candidate || r.th != nil && r.th[i] {
			if label, ok := t.s.secrets.Match(c); ok {
				w := t.where(r.n, i+1)
				w.Label = label
				return rejectAt("secret_column", w)
			}
		}
	}
	if t.header != nil {
		return t.data(r)
	}
	t.buffered = append(t.buffered, r)
	if anchor || len(t.buffered) >= headerWindow {
		return t.choose()
	}
	return nil
}

// choose takes the first buffered row with a header anchor, else the first of the greatest width, as the
// header. Rows before it are titles.
func (t *table) choose() error {
	at, wide := -1, -1
	for i, r := range t.buffered {
		for _, c := range r.cells {
			if at < 0 && len(c) <= 64 && wire.HeaderAnchor(c) {
				at = i
			}
		}
		if wide < 0 || len(r.cells) > len(t.buffered[wide].cells) {
			wide = i
		}
	}
	if at < 0 {
		at = wide
	}
	if at < 0 {
		return nil
	}
	t.header = t.buffered[at].cells
	t.nameCol, t.script = -1, -1
	for i, c := range t.header {
		switch wire.NormLabel(c) {
		case "name", "display name", "report name", "template name", "schedule name", "role name":
			if t.nameCol < 0 {
				t.nameCol = i
			}
		case "script", "script body", "custom script":
			t.script = i
		}
	}
	if t.s.columns && !t.checkOnly {
		for i, c := range t.header {
			if err := t.s.emit(wire.Record{
				Ref: fmt.Sprintf("t%dc%d", t.index, i+1), Kind: wire.KindColumn, Name: cut(strings.TrimSpace(c), 500, 1024),
				Declared: wire.DeclaredNotSupported,
			}); err != nil {
				return err
			}
		}
	}
	rest := t.buffered[at+1:]
	t.buffered = nil
	for _, r := range rest {
		if err := t.data(r); err != nil {
			return err
		}
	}
	return nil
}

func (t *table) data(r row) error {
	if t.rows++; t.rows > maxRows {
		return rejectAt("too_many_rows", t.where(r.n, 0))
	}
	if t.checkOnly || t.s.columns {
		return nil
	}
	cell := func(i int) string {
		if i < 0 || i >= len(r.cells) {
			return ""
		}
		return r.cells[i]
	}
	name := cell(t.nameCol)
	for i := 0; name == "" && i < len(r.cells); i++ {
		if i != t.script {
			name = r.cells[i]
		}
	}
	return t.s.emit(wire.Record{
		Ref: fmt.Sprintf("t%dr%d", t.index, r.n), Kind: "row", Name: cut(name, 500, 1024),
		Declared: wire.DeclaredNotSupported, Script: cut(cell(t.script), maxCellChars, 64<<10),
	})
}

// end closes the table: a table shorter than the header window still has its header chosen here.
func (t *table) end() error {
	if t.header != nil {
		return nil
	}
	return t.choose()
}

// cut shortens s to at most chars characters and size bytes, at a character boundary.
func cut(s string, chars, size int) string {
	n := 0
	for i, r := range s {
		if n++; n > chars || i+utf8.RuneLen(r) > size {
			return s[:i]
		}
	}
	return s
}
