package formats

import (
	"errors"
	"io"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/net/html"
)

var metaCharset = regexp.MustCompile(`(?i)<meta[^>]+charset\s*=\s*["']?([a-z0-9_:.-]+)`)

func htmlEncoding(head []byte) (encodingKind, error) {
	m := metaCharset.FindSubmatch(head)
	if m == nil {
		return encUTF8, nil
	}
	switch strings.ToLower(string(m[1])) {
	case "utf-8", "us-ascii":
		return encUTF8, nil
	case "windows-1252", "iso-8859-1":
		return encWindows1252, nil
	}
	return 0, reject("unsupported_encoding")
}

// voidElements have no end tag and so add no depth.
var voidElements = map[string]bool{
	"area": true, "base": true, "br": true, "col": true, "embed": true, "hr": true, "img": true, "input": true,
	"link": true, "meta": true, "param": true, "source": true, "track": true, "wbr": true,
}

// implied lists the open elements a start tag closes, because HTML lets their end tags be left out.
var implied = map[string][]string{
	"tr": {"td", "th", "tr"}, "td": {"td", "th"}, "th": {"td", "th"},
	"tbody": {"td", "th", "tr", "thead", "tbody"}, "tfoot": {"td", "th", "tr", "tbody"},
	"p": {"p"}, "li": {"li"}, "option": {"option"},
}

type htmlTable struct {
	t     *table
	rows  int
	cells []string
	th    []bool
	cell  []byte
	chars int
	size  int
	open  bool // inside a cell
	isTH  bool
}

func (h *htmlTable) endCell() error {
	if !h.open {
		return nil
	}
	h.open = false
	if len(h.cells) >= maxColumns {
		return rejectAt("too_many_columns", h.t.where(h.rows+1, 0))
	}
	h.cells = append(h.cells, strings.TrimSpace(string(h.cell)))
	h.th = append(h.th, h.isTH)
	h.cell = h.cell[:0]
	return nil
}

func (h *htmlTable) endRow() error {
	if err := h.endCell(); err != nil {
		return err
	}
	if h.cells == nil {
		return nil
	}
	h.rows++
	r := row{n: h.rows, cells: h.cells, th: h.th}
	h.cells, h.th, h.size = nil, nil, 0
	return h.t.add(r)
}

func (h *htmlTable) text(b []byte) error {
	if !h.open {
		return nil
	}
	if h.size += len(b); h.size > maxRowBytes {
		return rejectAt("row_too_large", h.t.where(h.rows+1, len(h.cells)+1))
	}
	h.cell = append(h.cell, b...)
	// Counted in bytes first; the exact character limit is the table's.
	if len(h.cell) > 4*maxCellChars {
		return rejectAt("cell_too_long", h.t.where(h.rows+1, len(h.cells)+1))
	}
	return nil
}

// parseHTML reads the tables of an HTML export with a tokenizer only: no tree is built and no src, href or
// base is ever read, let alone fetched. The only DOCTYPE accepted is the bare "<!DOCTYPE html>".
func parseHTML(r io.Reader, s *sink) error {
	d, err := detect(r, htmlEncoding)
	if err != nil {
		return err
	}
	z := html.NewTokenizer(d)
	z.SetMaxBuf(maxRowBytes)
	var stack []string
	var tables []*htmlTable // the open tables, innermost last
	top := func() *htmlTable {
		if len(tables) == 0 {
			return nil
		}
		return tables[len(tables)-1]
	}
	raw := false // inside script or style: their text is not content
	closeTable := func() error {
		h := top()
		if err := h.endRow(); err != nil {
			return err
		}
		tables = tables[:len(tables)-1]
		return h.t.end()
	}
	for {
		tt := z.Next()
		switch tt {
		case html.ErrorToken:
			switch err := z.Err(); {
			case errors.Is(err, io.EOF):
				for len(tables) > 0 {
					if err := closeTable(); err != nil {
						return err
					}
				}
				return nil
			case errors.Is(err, html.ErrBufferExceeded):
				return reject("row_too_large")
			default:
				return err
			}
		case html.DoctypeToken:
			if !strings.EqualFold(strings.TrimSpace(string(z.Text())), "html") {
				return reject("doctype_refused")
			}
		case html.TextToken:
			if h := top(); h != nil && !raw {
				if err := h.text(z.Text()); err != nil {
					return err
				}
			}
		case html.StartTagToken, html.SelfClosingTagToken:
			b, _ := z.TagName()
			name := string(b)
			if close := implied[name]; close != nil {
				// Never past the table that holds the element.
				for len(stack) > 0 && slices.Contains(close, stack[len(stack)-1]) {
					stack = stack[:len(stack)-1]
				}
			}
			if !voidElements[name] && tt == html.StartTagToken {
				if len(stack) >= maxDepth {
					return reject("nesting_too_deep")
				}
				stack = append(stack, name)
				raw = name == "script" || name == "style"
			}
			switch name {
			case "table":
				if tt == html.StartTagToken {
					tables = append(tables, &htmlTable{t: s.table(false)})
				}
			case "tr":
				if h := top(); h != nil {
					err = h.endRow()
				}
			case "td", "th":
				if h := top(); h != nil {
					err = h.endCell()
					h.open, h.isTH = true, name == "th"
				}
			case "br":
				if h := top(); h != nil {
					err = h.text([]byte{' '})
				}
			}
			if err != nil {
				return err
			}
		case html.EndTagToken:
			b, _ := z.TagName()
			name := string(b)
			raw = false
			for i := len(stack) - 1; i >= 0; i-- {
				if stack[i] == name {
					stack = stack[:i]
					break
				}
			}
			if h := top(); h != nil {
				switch name {
				case "td", "th":
					err = h.endCell()
				case "tr":
					err = h.endRow()
				case "table":
					err = closeTable()
				}
			}
			if err != nil {
				return err
			}
		}
	}
}
