// Package formats holds the parsers of the report exports the importer reads: CSV, XLSX and HTML (spec
// e2-11 §7). It runs only inside the parser process. Every cell is inert text: it is never evaluated,
// fetched, used as a path or filter, or interpreted as markup.
//
// The column layout of real ADMP exports is not known to this code. A table is read as a header row and
// data rows, and every data row is one inventory item the importer cannot translate yet.
package formats

import (
	"errors"
	"io"

	"github.com/skenzeriq/activediq/internal/migrationparser"
	"github.com/skenzeriq/activediq/internal/migrationparser/wire"
)

// All maps each source kind to its parser.
func All() map[string]migrationparser.ParseFunc {
	return map[string]migrationparser.ParseFunc{"csv": parser(parseCSV), "xlsx": parser(parseXLSX), "html": parser(parseHTML)}
}

// Hostile-file limits (spec e2-11 §7). They are ceilings; the host adds the memory, time and output limits.
const (
	maxInputBytes = 256 << 20
	maxRows       = 1_000_000
	maxColumns    = 1024
	maxRowBytes   = 1 << 20
	maxTotalCells = 20_000_000
	maxCellChars  = 32_767
	maxDepth      = 64
)

func reject(code string) error { return &migrationparser.Rejected{Code: code} }

func rejectAt(code string, where wire.Location) error {
	return &migrationparser.Rejected{Code: code, Where: where}
}

type parseFunc func(r io.Reader, s *sink) error

// sink is what all tables of one file share.
type sink struct {
	secrets wire.Secrets
	emit    func(wire.Record) error
	cells   int
	tables  int
	seen    bool // the file held at least one non-empty row
	columns bool // emit the header columns instead of the rows
}

func parser(parse parseFunc) migrationparser.ParseFunc {
	return func(r io.Reader, job wire.Job, emit func(wire.Record) error) error {
		// Without the list a secret column would pass unseen, so a job without one is refused.
		if len(job.Secrets.Labels) == 0 || len(job.Secrets.Attrs) == 0 {
			return errors.New("formats: the job carries no secret-column list")
		}
		s := &sink{secrets: job.Secrets, emit: emit, columns: job.Columns}
		if err := parse(&capped{r: r, left: maxInputBytes}, s); err != nil {
			return err
		}
		if !s.seen {
			return reject("empty_file")
		}
		return nil
	}
}

// capped refuses an input over the upload ceiling; the host's size gate is not trusted alone.
type capped struct {
	r    io.Reader
	left int64
}

func (c *capped) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if c.left -= int64(n); c.left < 0 {
		return 0, reject("file_too_large")
	}
	return n, err
}
