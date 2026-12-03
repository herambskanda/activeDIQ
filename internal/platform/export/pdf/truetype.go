package pdf

import (
	"bytes"
	"encoding/binary"
	"errors"
	"sort"
)

// A minimal TrueType (glyf) reader and subsetter for the embedded CJK faces. It reads the tables a PDF
// CIDFontType2 needs and writes a file in which only the used glyphs (and the glyphs composites use)
// keep their outlines. Glyph ids are preserved, so the PDF can use /CIDToGIDMap /Identity and the
// content stream can address glyphs by their original id. Variable-font tables are not read: the
// shipped faces are static instances (fonts/README.md).

var errBadFont = errors.New("pdf: malformed embedded font")

type ttf struct {
	upem      int
	numGlyphs int
	cmap      map[rune]uint16
	adv       []uint16 // advance width per glyph id, font units
	loca      []uint32 // numGlyphs+1 offsets into glyf
	glyf      []byte
	head      []byte
	hhea      []byte
	maxp      []byte
	hmtx      []byte
	bbox      [4]int16
	ascent    int16
	descent   int16
}

func be16(b []byte, o int) int { return int(binary.BigEndian.Uint16(b[o:])) }
func be32(b []byte, o int) int { return int(binary.BigEndian.Uint32(b[o:])) }

func parseTTF(b []byte) (f *ttf, err error) {
	defer func() {
		if recover() != nil {
			f, err = nil, errBadFont
		}
	}()
	if len(b) < 12 || be32(b, 0) != 0x00010000 {
		return nil, errBadFont
	}
	tables := map[string][]byte{}
	for i, n := 0, be16(b, 4); i < n; i++ {
		e := 12 + 16*i
		off, ln := be32(b, e+8), be32(b, e+12)
		if off < 0 || ln < 0 || off+ln > len(b) {
			return nil, errBadFont
		}
		tables[string(b[e:e+4])] = b[off : off+ln]
	}
	f = &ttf{head: tables["head"], hhea: tables["hhea"], maxp: tables["maxp"], hmtx: tables["hmtx"], glyf: tables["glyf"]}
	if len(f.head) < 54 || len(f.hhea) < 36 || len(f.maxp) < 6 || f.glyf == nil || tables["loca"] == nil || tables["cmap"] == nil {
		return nil, errBadFont
	}
	f.upem = be16(f.head, 18)
	for i := range f.bbox {
		f.bbox[i] = int16(be16(f.head, 36+2*i))
	}
	f.ascent, f.descent = int16(be16(f.hhea, 4)), int16(be16(f.hhea, 6))
	f.numGlyphs = be16(f.maxp, 4)
	if f.upem == 0 || f.numGlyphs == 0 {
		return nil, errBadFont
	}
	// loca
	loca := tables["loca"]
	f.loca = make([]uint32, f.numGlyphs+1)
	for i := range f.loca {
		if be16(f.head, 50) == 0 {
			f.loca[i] = uint32(be16(loca, 2*i) * 2)
		} else {
			f.loca[i] = uint32(be32(loca, 4*i))
		}
		if int(f.loca[i]) > len(f.glyf) || i > 0 && f.loca[i] < f.loca[i-1] {
			return nil, errBadFont
		}
	}
	// hmtx
	nh := be16(f.hhea, 34)
	if nh == 0 || len(f.hmtx) < 4*nh {
		return nil, errBadFont
	}
	f.adv = make([]uint16, f.numGlyphs)
	for g := range f.adv {
		f.adv[g] = uint16(be16(f.hmtx, 4*min(g, nh-1)))
	}
	// cmap: prefer (3,10) format 12, else a Unicode format 4.
	cm := tables["cmap"]
	f.cmap = map[rune]uint16{}
	best := -1
	for i, n := 0, be16(cm, 2); i < n; i++ {
		pid, eid, off := be16(cm, 4+8*i), be16(cm, 6+8*i), be32(cm, 8+8*i)
		switch {
		case pid == 3 && eid == 10 && be16(cm, off) == 12:
			best = off
		case best < 0 && (pid == 3 && eid == 1 || pid == 0) && be16(cm, off) == 4:
			best = off
		}
	}
	if best < 0 {
		return nil, errBadFont
	}
	if be16(cm, best) == 12 {
		for i, n := 0, be32(cm, best+12); i < n; i++ {
			s, e, g := be32(cm, best+16+12*i), be32(cm, best+20+12*i), be32(cm, best+24+12*i)
			for c := s; c <= e && c-s < 0x20000; c++ {
				if gid := g + c - s; gid > 0 && gid < f.numGlyphs {
					f.cmap[rune(c)] = uint16(gid)
				}
			}
		}
	} else {
		n := be16(cm, best+6) / 2
		endO, startO, deltaO, rangeO := best+14, best+16+2*n, best+16+4*n, best+16+6*n
		for i := 0; i < n; i++ {
			end, start, delta, ro := be16(cm, endO+2*i), be16(cm, startO+2*i), be16(cm, deltaO+2*i), be16(cm, rangeO+2*i)
			for c := start; c <= end && c != 0xFFFF; c++ {
				gid := 0
				if ro == 0 {
					gid = (c + delta) & 0xFFFF
				} else if p := rangeO + 2*i + ro + 2*(c-start); p+2 <= len(cm) {
					if g := be16(cm, p); g != 0 {
						gid = (g + delta) & 0xFFFF
					}
				}
				if gid > 0 && gid < f.numGlyphs {
					f.cmap[rune(c)] = uint16(gid)
				}
			}
		}
	}
	return f, nil
}

// glyphData is the outline bytes of glyph g.
func (f *ttf) glyphData(g int) []byte { return f.glyf[f.loca[g]:f.loca[g+1]] }

// components lists the glyph ids a composite glyph uses (none for a simple glyph).
func components(d []byte) (ids []int, ok bool) {
	if len(d) < 10 {
		return nil, len(d) == 0
	}
	if int16(be16(d, 0)) >= 0 {
		return nil, true
	}
	for o := 10; ; {
		if o+4 > len(d) {
			return nil, false
		}
		flags := be16(d, o)
		ids = append(ids, be16(d, o+2))
		o += 4
		if flags&0x1 != 0 {
			o += 4
		} else {
			o += 2
		}
		switch {
		case flags&0x8 != 0:
			o += 2
		case flags&0x40 != 0:
			o += 4
		case flags&0x80 != 0:
			o += 8
		}
		if flags&0x20 == 0 {
			return ids, o <= len(d)
		}
	}
}

// subset returns a TrueType file in which only the glyphs in used (plus .notdef and composite parts)
// keep outlines; every glyph id and advance width is unchanged.
func (f *ttf) subset(used []uint16) ([]byte, error) {
	keep := map[int]bool{0: true}
	queue := []int{0}
	for _, g := range used {
		if !keep[int(g)] {
			keep[int(g)] = true
		}
		queue = append(queue, int(g))
	}
	for seen := map[int]bool{}; len(queue) > 0; {
		g := queue[0]
		queue = queue[1:]
		if seen[g] || g < 0 || g >= f.numGlyphs {
			continue
		}
		seen[g] = true
		ids, ok := components(f.glyphData(g))
		if !ok {
			return nil, errBadFont
		}
		for _, c := range ids {
			keep[c] = true
			queue = append(queue, c)
		}
	}
	var glyf bytes.Buffer
	loca := make([]byte, 4*(f.numGlyphs+1))
	for g := 0; g < f.numGlyphs; g++ {
		binary.BigEndian.PutUint32(loca[4*g:], uint32(glyf.Len()))
		if keep[g] {
			glyf.Write(f.glyphData(g))
			for glyf.Len()%4 != 0 {
				glyf.WriteByte(0)
			}
		}
	}
	binary.BigEndian.PutUint32(loca[4*f.numGlyphs:], uint32(glyf.Len()))
	head := append([]byte(nil), f.head...)
	binary.BigEndian.PutUint32(head[8:], 0) // checksumAdjustment
	binary.BigEndian.PutUint16(head[50:], 1)
	tabs := map[string][]byte{"head": head, "hhea": f.hhea, "maxp": f.maxp, "hmtx": f.hmtx, "loca": loca, "glyf": glyf.Bytes()}
	tags := make([]string, 0, len(tabs))
	for t := range tabs {
		tags = append(tags, t)
	}
	sort.Strings(tags)
	out := make([]byte, 12+16*len(tags))
	binary.BigEndian.PutUint32(out, 0x00010000)
	binary.BigEndian.PutUint16(out[4:], uint16(len(tags)))
	for i, t := range tags {
		d := tabs[t]
		e := 12 + 16*i
		copy(out[e:], t)
		binary.BigEndian.PutUint32(out[e+4:], checksum(d))
		binary.BigEndian.PutUint32(out[e+8:], uint32(len(out)))
		binary.BigEndian.PutUint32(out[e+12:], uint32(len(d)))
		out = append(out, d...)
		for len(out)%4 != 0 {
			out = append(out, 0)
		}
	}
	return out, nil
}

func checksum(d []byte) uint32 {
	var s uint32
	for i := 0; i < len(d); i += 4 {
		var w [4]byte
		copy(w[:], d[i:])
		s += binary.BigEndian.Uint32(w[:])
	}
	return s
}
