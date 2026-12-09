package migration

import (
	"bytes"
	"encoding/csv"
	"errors"
	"fmt"
	"html"
	"io"
	"regexp"
	"strings"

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
	"recovery key id and password": {}, "managed password": {},
}

// normLabel lower-cases a header cell, drops a byte-order mark, and folds every run of non-alphanumeric
// characters to one space, so "LAPS_Password", "LAPS  password " and "laps-password" are one label.
func normLabel(s string) string {
	s = strings.TrimPrefix(s, "\ufeff")
	var b strings.Builder
	space := false
	for _, r := range strings.ToLower(s) {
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
// (spec §6.4a.1, AC-15a). head is at most HeaderWindow bytes of the stream. CSV reads its first record,
// HTML the header cells (th) of its first rows. XLSX is a ZIP: its header lives in compressed shared
// strings, so the check cannot decide here and runs in the isolated parser instead (§2a item 2); the only
// copy that exists until then is the encrypted quarantine object. A db_dump has no header.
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
	// The first record only: cut at the first line break outside a quoted field is csv's job, so hand it the
	// window and read one record. A header longer than the window is refused, not guessed at.
	if len(head) >= HeaderWindow && bytes.IndexByte(head, '\n') < 0 {
		return fmt.Errorf("%w: the CSV header line is longer than %d bytes", ErrInvalid, HeaderWindow)
	}
	r := csv.NewReader(bytes.NewReader(head))
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	r.ReuseRecord = true
	rec, err := r.Read()
	if errors.Is(err, io.EOF) {
		return nil
	}
	if err != nil {
		// A window that ends inside a quoted header cell, or a malformed first line, is not a header we can
		// vouch for: fail closed.
		return fmt.Errorf("%w: the first line is not a readable CSV header", ErrInvalid)
	}
	for _, c := range rec {
		if secretHeader(c) {
			return &SecretColumnError{Column: columnName(c)}
		}
	}
	return nil
}

var (
	thRe  = regexp.MustCompile(`(?is)<th\b[^>]*>(.*?)</th\s*>`)
	tagRe = regexp.MustCompile(`(?s)<[^>]*>`)
)

func checkHTMLHeader(head []byte) error {
	for _, m := range thRe.FindAllSubmatch(head, -1) {
		cell := html.UnescapeString(tagRe.ReplaceAllString(string(m[1]), ""))
		if secretHeader(cell) {
			return &SecretColumnError{Column: columnName(cell)}
		}
	}
	return nil
}

// columnName is the header text as shown in the refusal: trimmed and bounded, control characters dropped,
// because it is echoed to the admin and written nowhere else.
func columnName(c string) string {
	c = strings.TrimSpace(strings.TrimPrefix(c, "\ufeff"))
	var b strings.Builder
	for _, r := range c {
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
		if b.Len() >= 100 {
			break
		}
	}
	return b.String()
}
