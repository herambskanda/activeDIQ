package formats

import (
	"archive/zip"
	"bufio"
	"bytes"
	"compress/flate"
	"errors"
	"io"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/skenzeriq/activediq/internal/migrationparser/wire"
)

// Archive limits (spec e2-11 §7), counted on the bytes actually produced.
const (
	maxEntries      = 10_000
	maxExpanded     = 1 << 30
	maxRatio        = 100
	ratioFloorBytes = 1 << 20 // a small, very compressible part is not a bomb
)

// archive is the entries of one XLSX held in memory. Nothing is ever extracted.
type archive struct {
	files map[string]*zip.File // by lower-cased name: part names are case-insensitive
	names []string
}

// entryName quotes an attacker-chosen name for a Location.
func entryName(name string) wire.Location {
	q := strconv.QuoteToASCII(cut(name, wire.MaxEntry, wire.MaxEntry))
	return wire.Location{Entry: cut(q, wire.MaxEntry, wire.MaxEntry)}
}

var deviceNames = []string{"con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8", "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9"}

func badName(name string) bool {
	if name == "" || strings.HasPrefix(name, "/") || strings.ContainsAny(name, "\\:\x00") {
		return true
	}
	for _, seg := range strings.Split(strings.TrimSuffix(name, "/"), "/") {
		base, _, _ := strings.Cut(strings.ToLower(seg), ".")
		if seg == "" || seg == "." || seg == ".." || slices.Contains(deviceNames, base) {
			return true
		}
	}
	return false
}

var archiveExtensions = []string{".zip", ".xlsx", ".xlsm", ".jar", ".7z", ".gz", ".tgz", ".tar", ".rar", ".cab", ".bz2", ".xz"}

var archiveMagic = [][]byte{[]byte("PK\x03\x04"), {0x1f, 0x8b}, []byte("7z\xbc\xaf\x27\x1c"), []byte("Rar!\x1a\x07"), []byte("MSCF")}

// counting is a flate input that knows how many compressed bytes were really consumed.
type counting struct {
	r *bufio.Reader
	n int64
}

func (c *counting) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func (c *counting) ReadByte() (byte, error) {
	b, err := c.r.ReadByte()
	if err == nil {
		c.n++
	}
	return b, err
}

// open returns the decompressed bytes of an entry and the count of compressed bytes consumed. Sizes the
// directory declares are not used.
func open(f *zip.File) (io.Reader, *counting, error) {
	raw, err := f.OpenRaw()
	if err != nil {
		return nil, nil, rejectAt("xlsx_malformed", entryName(f.Name))
	}
	c := &counting{r: bufio.NewReader(raw)}
	switch f.Method {
	case zip.Store:
		return c, c, nil
	case zip.Deflate:
		return flate.NewReader(c), c, nil
	}
	return nil, nil, rejectAt("zip_method", entryName(f.Name))
}

// openArchive validates every entry name and inflates every entry once, so that a bomb, a lying
// directory or a nested archive is found before any part is read for content.
func openArchive(r io.Reader) (*archive, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil && !errors.Is(err, zip.ErrInsecurePath) {
		return nil, reject("xlsx_malformed")
	}
	if len(z.File) > maxEntries {
		return nil, rejectAt("zip_too_many_entries", entryName(z.File[maxEntries].Name))
	}
	a := &archive{files: map[string]*zip.File{}}
	for _, f := range z.File {
		key := strings.ToLower(f.Name)
		switch {
		case badName(f.Name):
			return nil, rejectAt("zip_entry_name", entryName(f.Name))
		case a.files[key] != nil:
			return nil, rejectAt("zip_duplicate_entry", entryName(f.Name))
		case f.Mode()&fs.ModeType&^fs.ModeDir != 0:
			return nil, rejectAt("zip_link", entryName(f.Name))
		case f.Flags&1 != 0:
			return nil, rejectAt("zip_encrypted", entryName(f.Name))
		case slices.Contains(archiveExtensions, path.Ext(key)):
			return nil, rejectAt("zip_nested_archive", entryName(f.Name))
		case path.Base(key) == "vbaproject.bin":
			return nil, rejectAt("xlsm_refused", entryName(f.Name))
		}
		a.files[key] = f
		a.names = append(a.names, key)
	}
	var total int64
	for _, name := range a.names {
		f := a.files[name]
		if strings.HasSuffix(f.Name, "/") {
			continue
		}
		n, err := inflate(f, maxExpanded-total)
		if err != nil {
			return nil, err
		}
		total += n
	}
	return a, nil
}

// inflate reads an entry to its end, within left bytes of the archive's total, and returns its size.
func inflate(f *zip.File, left int64) (int64, error) {
	r, c, err := open(f)
	if err != nil {
		return 0, err
	}
	buf := make([]byte, 64<<10)
	var n int64
	for {
		m, err := r.Read(buf)
		if n == 0 && m > 0 {
			for _, magic := range archiveMagic {
				if bytes.HasPrefix(buf[:m], magic) {
					return 0, rejectAt("zip_nested_archive", entryName(f.Name))
				}
			}
		}
		n += int64(m)
		switch {
		case n > left:
			return 0, rejectAt("zip_too_large", entryName(f.Name))
		case n > ratioFloorBytes && n > maxRatio*c.n:
			return 0, rejectAt("zip_ratio", entryName(f.Name))
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return 0, rejectAt("xlsx_malformed", entryName(f.Name))
		}
	}
	if uint64(n) != f.UncompressedSize64 {
		return 0, rejectAt("zip_size_mismatch", entryName(f.Name))
	}
	return n, nil
}

// part opens a named part; ok is false when the archive has none.
func (a *archive) part(name string) (r io.Reader, ok bool, err error) {
	f := a.files[strings.ToLower(name)]
	if f == nil {
		return nil, false, nil
	}
	r, _, err = open(f)
	return r, err == nil, err
}
