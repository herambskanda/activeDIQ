package formats

import (
	"bufio"
	"errors"
	"io"
	"unicode/utf8"
)

// parseCSV reads RFC 4180 text with comma, semicolon or tab separators (ADMP uses the locale's list
// separator). It is a reading-only tokenizer: the limits apply while a cell grows, before it is complete.
func parseCSV(r io.Reader, s *sink) error {
	d, err := detect(r, nil)
	if err != nil {
		return err
	}
	br := bufio.NewReaderSize(d, 64<<10)
	head, err := br.Peek(64 << 10)
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	sep := separator(head)

	t := s.table(false)
	var cells []string
	var cur []byte
	line, chars, size := 1, 0, 0
	quoted, closed := false, false
	cell := func() error {
		if len(cells) >= maxColumns {
			return rejectAt("too_many_columns", t.where(line, 0))
		}
		cells = append(cells, string(cur))
		cur, chars, closed = cur[:0], 0, false
		return nil
	}
	end := func() error {
		if err := cell(); err != nil {
			return err
		}
		err := t.add(row{n: line, cells: cells})
		cells, size = nil, 0
		line++
		if line > maxRows+headerWindow+1 {
			return rejectAt("too_many_rows", t.where(line, 0))
		}
		return err
	}
	put := func(c rune) error {
		if chars++; chars > maxCellChars {
			return rejectAt("cell_too_long", t.where(line, len(cells)+1))
		}
		if size += utf8.RuneLen(c); size > maxRowBytes {
			return rejectAt("row_too_large", t.where(line, len(cells)+1))
		}
		cur = utf8.AppendRune(cur, c)
		return nil
	}
	for {
		c, _, err := br.ReadRune()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		switch {
		case quoted && c == '"':
			if next, _ := br.Peek(1); len(next) == 1 && next[0] == '"' {
				_, _ = br.Discard(1)
				err = put('"')
			} else {
				quoted, closed = false, true
			}
		case quoted:
			err = put(c)
		case c == sep:
			size++
			err = cell()
		case c == '\n' || c == '\r':
			if next, _ := br.Peek(1); c == '\r' && len(next) == 1 && next[0] == '\n' {
				_, _ = br.Discard(1)
			}
			err = end()
		case closed:
			err = rejectAt("csv_malformed", t.where(line, len(cells)+1))
		case c == '"' && len(cur) == 0:
			quoted = true
		default:
			err = put(c)
		}
		if err != nil {
			return err
		}
	}
	if quoted {
		return rejectAt("csv_malformed", t.where(line, len(cells)+1))
	}
	if len(cells) > 0 || len(cur) > 0 || closed {
		if err := end(); err != nil {
			return err
		}
	}
	return t.end()
}

// separator is the most frequent of comma, semicolon and tab outside quotes in the first five lines.
func separator(head []byte) rune {
	var count [3]int
	quoted, lines := false, 0
	for _, c := range head {
		switch {
		case c == '"':
			quoted = !quoted
		case quoted:
		case c == ',':
			count[0]++
		case c == ';':
			count[1]++
		case c == '\t':
			count[2]++
		case c == '\n':
			lines++
		}
		if lines == 5 {
			break
		}
	}
	best := 0
	for i := range count {
		if count[i] > count[best] {
			best = i
		}
	}
	return []rune{',', ';', '\t'}[best]
}
