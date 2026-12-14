package formats

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"unicode/utf16"
	"unicode/utf8"
)

type encodingKind int

const (
	encUTF8 encodingKind = iota
	encUTF16LE
	encWindows1252
)

// decoded reads text in one of the three accepted encodings as UTF-8. An invalid sequence refuses the
// file (nothing is replaced), as do NUL and the C0 controls other than TAB, CR and LF.
type decoded struct {
	r    *bufio.Reader
	enc  encodingKind
	rest []byte // an encoded rune that did not fit the last Read
	buf  [utf8.UTFMax]byte
}

// detect picks the encoding from a byte-order mark, else from declared, which sees the first bytes.
func detect(r io.Reader, declared func(head []byte) (encodingKind, error)) (*decoded, error) {
	br := bufio.NewReaderSize(r, 4096)
	head, err := br.Peek(1024)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	d := &decoded{r: br}
	switch {
	case bytes.HasPrefix(head, []byte{0xef, 0xbb, 0xbf}):
		_, err = br.Discard(3)
	case bytes.HasPrefix(head, []byte{0xff, 0xfe}):
		d.enc = encUTF16LE
		_, err = br.Discard(2)
	case bytes.HasPrefix(head, []byte{0xfe, 0xff}):
		return nil, reject("unsupported_encoding")
	default:
		err = nil
		if declared != nil {
			d.enc, err = declared(head)
		}
	}
	if err != nil {
		return nil, err
	}
	return d, nil
}

// windows1252 maps 0x80..0x9f; 0 is a byte the code page does not define.
var windows1252 = [32]rune{
	0x20ac, 0, 0x201a, 0x0192, 0x201e, 0x2026, 0x2020, 0x2021, 0x02c6, 0x2030, 0x0160, 0x2039, 0x0152, 0, 0x017d, 0,
	0, 0x2018, 0x2019, 0x201c, 0x201d, 0x2022, 0x2013, 0x2014, 0x02dc, 0x2122, 0x0161, 0x203a, 0x0153, 0, 0x017e, 0x0178,
}

func (d *decoded) next() (rune, error) {
	var c rune
	switch d.enc {
	case encUTF8:
		r, size, err := d.r.ReadRune()
		if err != nil {
			return 0, err
		}
		if r == utf8.RuneError && size == 1 {
			return 0, reject("invalid_encoding")
		}
		c = r
	case encWindows1252:
		b, err := d.r.ReadByte()
		if err != nil {
			return 0, err
		}
		c = rune(b)
		if b >= 0x80 && b <= 0x9f {
			if c = windows1252[b-0x80]; c == 0 {
				return 0, reject("invalid_encoding")
			}
		}
	case encUTF16LE:
		u, err := d.unit()
		if err != nil {
			return 0, err
		}
		c = rune(u)
		if utf16.IsSurrogate(c) {
			low, err := d.unit()
			if errors.Is(err, io.EOF) {
				return 0, reject("invalid_encoding")
			}
			if err != nil {
				return 0, err
			}
			if c = utf16.DecodeRune(c, rune(low)); c == utf8.RuneError {
				return 0, reject("invalid_encoding")
			}
		}
	}
	if c < 0x20 && c != '\t' && c != '\r' && c != '\n' {
		return 0, reject("control_character")
	}
	return c, nil
}

func (d *decoded) unit() (uint16, error) {
	lo, err := d.r.ReadByte()
	if err != nil {
		return 0, err
	}
	hi, err := d.r.ReadByte()
	if errors.Is(err, io.EOF) {
		return 0, reject("invalid_encoding")
	}
	return uint16(lo) | uint16(hi)<<8, err
}

func (d *decoded) Read(p []byte) (int, error) {
	n := 0
	for n < len(p) {
		if len(d.rest) > 0 {
			c := copy(p[n:], d.rest)
			n, d.rest = n+c, d.rest[c:]
			continue
		}
		r, err := d.next()
		if err != nil {
			return n, err
		}
		d.rest = utf8.AppendRune(d.buf[:0], r)
	}
	return n, nil
}
