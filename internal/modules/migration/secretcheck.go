package migration

import (
	"bytes"
	"errors"
	"fmt"
	"html"
	"regexp"
	"strings"
	"unicode"

	"github.com/skenzeriq/activediq/internal/directory/attr/secretattr"
)

// HeaderWindow is how many leading bytes of an upload the secret-column check reads (spec e2-11 §6.4a.1).
// Upload holds them in memory, checks them, and only then opens the quarantine object, so a file that
// names a secret column never has a byte written anywhere.
const HeaderWindow = 64 << 10

// ErrSecretColumn is returned, wrapped in *SecretColumnError, when an upload's header names a secret column.
var ErrSecretColumn = errors.New("migration: the export contains a secret column")

// SecretColumnError names the column that made the upload refuse. It carries the column name only,
// never a value of the file (spec §6.4a.1: "The failure names the column, never a value").
type SecretColumnError struct{ Column string }

// RefusalSecretColumn is the limit code a job refused for a secret column is recorded with.
const RefusalSecretColumn = "secret_column"

// refusedLabelRe is the shape of the label recorded for a refusal: what normLabel emits, bounded.
var refusedLabelRe = regexp.MustCompile(`^[a-z0-9][a-z0-9 ]{0,99}$`)

// label is the normalised column name recorded in the audit event: lower-case letters, digits and single
// spaces only, so no raw file text reaches the audit trail.
func (e *SecretColumnError) Label() string {
	l := normLabel(e.Column)
	if len(l) > 100 {
		l = strings.TrimRight(l[:100], " ")
	}
	if !refusedLabelRe.MatchString(l) {
		return "secret column"
	}
	return l
}

func (e *SecretColumnError) Error() string {
	return fmt.Sprintf("%s: %q; export the report again without it", ErrSecretColumn.Error(), e.Column)
}

// Unwrap lets errors.Is(err, ErrSecretColumn) match.
func (e *SecretColumnError) Unwrap() error { return ErrSecretColumn }

// secretLabels are ADMP's display labels of columns that carry a secret, normalised by normLabel. The list
// is English and reviewed; a localised export can evade it (spec §6.4a.1, stated residual). The AD attribute
// names are matched separately, against secretattr's static list. "Password Last Set" and similar columns
// are not secrets and are not on the list: only the whole label matches, never a substring.
var secretLabels = map[string]struct{}{
	"password": {}, "passwords": {}, "initial password": {}, "new password": {}, "current password": {},
	"laps password": {}, "laps passwords": {}, "laps password history": {}, "local administrator password": {},
	"local admin password": {}, "administrator password": {}, "dsrm password": {},
	"recovery password": {}, "bitlocker recovery password": {}, "bitlocker recovery key": {}, "recovery key": {},
	"recovery key id and password": {}, "managed password": {}, "default password": {}, "temporary password": {},
}

// normLabel lower-cases a header cell, drops a byte-order mark and Unicode format characters (soft hyphen,
// zero-width space and joiners), and folds every run of non-alphanumeric
// characters to one space, so "LAPS_Password", "LAPS  password " and "laps-password" are one label.
func normLabel(s string) string {
	s = strings.TrimPrefix(s, "\ufeff")
	var b strings.Builder
	space := false
	for _, r := range strings.ToLower(s) {
		if unicode.Is(unicode.Cf, r) {
			continue // "Pass\u00adword" is "password": an invisible character must not split the label
		}
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			if space && b.Len() > 0 {
				b.WriteByte(' ')
			}
			space = false
			b.WriteRune(r)
			continue
		}
		space = true
	}
	return b.String()
}

func secretHeader(cell string) bool {
	t := strings.TrimPrefix(strings.TrimSpace(cell), "\ufeff")
	if t == "" {
		return false
	}
	if secretattr.IsStatic(t) {
		return true
	}
	_, ok := secretLabels[normLabel(t)]
	return ok
}

// CheckSecretHeader inspects the first bytes of an upload and refuses a header that names a secret column
// (spec §6.4a.1, AC-15a). head is at most HeaderWindow bytes of the stream. CSV tests every cell of every
// record that may be the header (first non-empty, first widest, or holding a header anchor; a title or blank
// first line must not hide the header), HTML the same for td cells and every th cell. When the window cannot show a complete record or row the file is refused:
// over-refusal costs a re-export, a pass costs a secret at rest. XLSX is a ZIP: its header lives in
// compressed shared strings, so the check cannot decide here and runs in the isolated parser instead (§2a
// item 2); the only copy that exists until then is the encrypted quarantine object. A db_dump has no header.
//
// An error that is not a *SecretColumnError means the header could not be read as the declared kind.
func CheckSecretHeader(kind SourceKind, head []byte) error {
	switch kind {
	case SourceCSV, SourceHTML:
		// A NUL byte means UTF-16 or binary: its header cannot be read here, and a secret column in it would
		// pass the check unseen. Spec AC-06a refuses UTF-16 at parse; here it is refused before it is stored.
		if bytes.IndexByte(head, 0) >= 0 {
			return fmt.Errorf("%w: the header is not UTF-8 text", ErrInvalid)
		}
		if kind == SourceHTML {
			return checkHTMLHeader(head)
		}
		return checkCSVHeader(head)
	case SourceXLSX, SourceDBDump:
		return nil
	}
	return fmt.Errorf("%w: unknown source kind", ErrInvalid)
}

func checkCSVHeader(head []byte) error {
	full := len(head) >= HeaderWindow
	recs, ok := records(head, full)
	if !ok {
		return fmt.Errorf("%w: the CSV header could not be read in the first %d bytes (a quoted cell runs past them)", ErrInvalid, HeaderWindow)
	}
	if full && len(recs) == 0 {
		return fmt.Errorf("%w: the CSV has no complete line in the first %d bytes", ErrInvalid, HeaderWindow)
	}
	header := headerRows(recs)
	for i, rec := range recs {
		if !header[i] {
			continue // a data row: a value "password" is not a column (the value scan is the parser's, §6.4a.2)
		}
		for _, c := range rec {
			if secretHeader(c) {
				return &SecretColumnError{Column: columnName(c)}
			}
		}
	}
	return nil
}

// headerAnchors are non-secret column labels (normalised by normLabel) that a header row carries and a data
// row does not: a record holding one is tested as a header wherever it sits in the window.
var headerAnchors = map[string]struct{}{
	"name": {}, "display name": {}, "full name": {}, "user name": {}, "username": {}, "logon name": {},
	"user logon name": {}, "sam account name": {}, "samaccountname": {}, "computer name": {}, "computer": {},
	"dns name": {}, "dns host name": {}, "dnshostname": {}, "distinguished name": {}, "distinguishedname": {},
	"dn": {}, "cn": {}, "common name": {}, "object name": {}, "ou name": {}, "domain": {}, "domain name": {},
	"group name": {}, "technician": {}, "attribute": {}, "attribute name": {},
}

// headerRows marks the rows that may be the header: the first row with a non-empty cell, the first row of the
// window's greatest width (a title line is narrower than its table), every row holding a header anchor, and
// every row of a single-column window. Marking too many only refuses more; a data row is tested only when it
// looks like a header, so a user whose description is "password" does not refuse the export.
func headerRows(rows [][]string) []bool {
	mark := make([]bool, len(rows))
	width, wide, first := 0, -1, -1
	for i, r := range rows {
		if len(r) > width {
			width, wide = len(r), i
		}
		for _, c := range r {
			if first < 0 && strings.TrimSpace(c) != "" {
				first = i
			}
			if _, ok := headerAnchors[normLabel(c)]; ok {
				mark[i] = true
			}
		}
	}
	for i := range mark {
		mark[i] = mark[i] || width < 2 || i == wide || i == first
	}
	return mark
}

// tagRe finds the table tags that delimit cells; tagStripRe removes inline tags inside a cell.
var (
	tagRe      = regexp.MustCompile(`(?is)</?t[hdr]\b[^>]*>`)
	tagStripRe = regexp.MustCompile(`(?s)<[^>]*>`)
	rowEndRe   = regexp.MustCompile(`(?i)</tr\s*>`)
)

// checkHTMLHeader tests every th cell and the td cells of records that may be the header. A cell runs to the next table tag, so an omitted
// end tag does not hide it. A full window with no row end is refused: the table starts past the window.
func checkHTMLHeader(head []byte) error {
	full := len(head) >= HeaderWindow
	if full && !rowEndRe.Match(head) {
		return fmt.Errorf("%w: no table row ends in the first %d bytes of the HTML", ErrInvalid, HeaderWindow)
	}
	// Cells are grouped into rows; a th cell is always a header cell, a td cell only in a header row.
	type cell struct {
		text string
		th   bool
	}
	var rows [][]cell
	tags := tagRe.FindAllIndex(head, -1)
	for i, loc := range tags {
		open := head[loc[0]:loc[1]]
		if len(open) < 3 || open[1] == '/' {
			continue // a closing tag
		}
		if (open[2] | 0x20) == 'r' {
			rows = append(rows, nil)
			continue
		}
		end := len(head)
		if i+1 < len(tags) {
			end = tags[i+1][0]
		} else if full {
			continue // cut by the window: a partial cell is not a cell
		}
		if len(rows) == 0 {
			rows = append(rows, nil)
		}
		c := cell{html.UnescapeString(tagStripRe.ReplaceAllString(string(head[loc[1]:end]), "")), (open[2] | 0x20) == 'h'}
		rows[len(rows)-1] = append(rows[len(rows)-1], c)
	}
	texts := make([][]string, len(rows))
	for i, r := range rows {
		for _, c := range r {
			texts[i] = append(texts[i], c.text)
		}
	}
	header := headerRows(texts)
	for i, r := range rows {
		for _, c := range r {
			if (c.th || header[i]) && secretHeader(c.text) {
				return &SecretColumnError{Column: columnName(c.text)}
			}
		}
	}
	return nil
}

// columnName is the header text as shown in the refusal: trimmed and bounded, control characters dropped,
// because it is echoed to the admin and written nowhere else (the audit event holds its normalised label).
func columnName(c string) string {
	c = strings.TrimSpace(strings.TrimPrefix(c, "\ufeff"))
	var b strings.Builder
	for _, r := range c {
		if r < 0x20 || r == 0x7f || unicode.Is(unicode.Cf, r) {
			continue
		}
		b.WriteRune(r)
		if b.Len() >= 100 {
			break
		}
	}
	return b.String()
}

// records splits the window into CSV records. It is not a CSV parser (parsing is the parser process's job):
// it reads just enough for the secret check. A double quote opens quoting only at the start of a cell
// (RFC 4180), "" inside quotes is a quote, and CR, LF and CRLF end a record; cells split on comma, semicolon
// and tab because ADMP exports use the locale's list separator. It returns the records that are complete
// in the window; a final unterminated record counts only when the window is not full (the file ended). ok
// is false when the window ends inside a quoted cell: the rest of that cell, and so of the header, is unseen.
func records(head []byte, full bool) (recs [][]string, ok bool) {
	var cells []string
	var cur []byte
	quoted, closed := false, false
	for i := 0; i < len(head); i++ {
		c := head[i]
		switch {
		case c == '"' && quoted:
			if i+1 < len(head) && head[i+1] == '"' {
				cur = append(cur, '"')
				i++
			} else {
				quoted, closed = false, true
			}
		case c == '"' && len(cur) == 0 && !closed:
			quoted = true
		case quoted:
			cur = append(cur, c)
		case c == ',' || c == ';' || c == '\t':
			cells, cur, closed = append(cells, string(cur)), cur[:0], false
		case c == '\n' || c == '\r':
			if c == '\r' && i+1 < len(head) && head[i+1] == '\n' {
				i++
			}
			recs = append(recs, append(cells, string(cur)))
			cells, cur, closed = nil, cur[:0], false
		default:
			cur = append(cur, c)
		}
	}
	if quoted {
		return nil, false
	}
	if !full && (len(cells) > 0 || len(cur) > 0) {
		recs = append(recs, append(cells, string(cur)))
	}
	return recs, true
}
