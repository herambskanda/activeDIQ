package pdf

import (
	"bytes"
	"compress/zlib"
	_ "embed"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// Embedded CJK faces (T-1154). Noto Sans SC (Han, kana, CJK punctuation, Latin/Greek/Cyrillic) and
// Noto Sans KR (Hangul) are SIL OFL 1.1 files under fonts/. A character the standard Helvetica lacks and
// one of these faces has is drawn from a per-document subset of that face (CIDFontType2, Identity-H,
// /CIDToGIDMap /Identity), with a /ToUnicode map so extracted text equals the input (PDF-13). A character
// in no face still takes the visible-fallback path.

//go:embed fonts/NotoSansSC-Regular-subset.ttf
var notoSansSC []byte

//go:embed fonts/NotoSansKR-Regular-subset.ttf
var notoSansKR []byte

// cidBase is the first font index of the embedded faces; indexes below it are the standard fonts and
// the fallback fonts.
const cidBase = 1000

// boldStroke is the stroke width, as a fraction of the font size, that emulates bold on an embedded
// Regular face (text render mode 2, fill and stroke).
const boldStroke = 0.025

type faceDef struct {
	name string
	data []byte
}

var faceDefs = []faceDef{{"NotoSansSC", notoSansSC}, {"NotoSansKR", notoSansKR}}

var (
	facesOnce sync.Once
	faces     []*ttf // nil entry: the file failed to parse and the face is unavailable
)

func loadFaces() []*ttf {
	facesOnce.Do(func() {
		faces = make([]*ttf, len(faceDefs))
		for i, d := range faceDefs {
			faces[i], _ = parseTTF(d.data)
		}
	})
	return faces
}

// cidFace is one embedded face in use by a document.
type cidFace struct {
	idx  int
	rune map[uint16]rune // glyph id -> the one character it stands for
	gids []uint16        // in first-use order
}

// embedded returns the glyph for r in the first face that has one, or ok false. A glyph id already
// standing for a different character is refused (a ToUnicode entry maps one id to one string), so
// that character takes the fallback path and extraction stays exact.
func (f *fontRegistry) embedded(r rune) (font int, gid uint16, adv float64, ok bool) {
	for i, face := range loadFaces() {
		if face == nil {
			continue
		}
		g, has := face.cmap[r]
		if !has {
			continue
		}
		cf := f.cid[i]
		if cf == nil {
			cf = &cidFace{idx: i, rune: map[uint16]rune{}}
			f.cid[i] = cf
		}
		if prev, used := cf.rune[g]; used && prev != r {
			return 0, 0, 0, false
		}
		if _, used := cf.rune[g]; !used {
			cf.rune[g] = r
			cf.gids = append(cf.gids, g)
		}
		return cidBase + i, g, float64(face.adv[g]) * 1000 / float64(face.upem), true
	}
	return 0, 0, 0, false
}

// writeCID writes the Type0 font of one embedded face and returns its object number.
func (p *Writer) writeCID(cf *cidFace) (int, error) {
	face := loadFaces()[cf.idx]
	gids := append([]uint16(nil), cf.gids...)
	sort.Slice(gids, func(a, b int) bool { return gids[a] < gids[b] })
	sub, err := face.subset(gids)
	if err != nil {
		return 0, err
	}
	var sum uint32
	for _, g := range gids {
		sum = sum*31 + uint32(g)
	}
	tag := make([]byte, 6)
	for i := range tag {
		tag[i] = 'A' + byte(sum%26)
		sum /= 26
	}
	base := string(tag) + "+" + faceDefs[cf.idx].name
	scale := 1000 / float64(face.upem)
	k := func(v int16) string { return strconv.Itoa(int(float64(v) * scale)) }

	var z bytes.Buffer
	zw := zlib.NewWriter(&z)
	zw.Write(sub)
	zw.Close()
	ffID := p.newID()
	p.obj(ffID, "<< /Length1 "+strconv.Itoa(len(sub))+" /Filter /FlateDecode /Length "+strconv.Itoa(z.Len())+" >>\nstream\n", z.Bytes(), "\nendstream")

	fdID := p.newID()
	p.obj(fdID, "<< /Type /FontDescriptor /FontName /"+base+" /Flags 4 /FontBBox ["+k(face.bbox[0])+" "+k(face.bbox[1])+" "+k(face.bbox[2])+" "+k(face.bbox[3])+
		"] /ItalicAngle 0 /Ascent "+k(face.ascent)+" /Descent "+k(face.descent)+" /CapHeight 733 /StemV 80 /FontFile2 "+ref(ffID)+" >>", nil, "")

	var w strings.Builder
	for _, g := range gids {
		w.WriteString(strconv.Itoa(int(g)) + " [" + strconv.Itoa(int(float64(face.adv[g])*scale+0.5)) + "] ")
	}
	cidID := p.newID()
	p.obj(cidID, "<< /Type /Font /Subtype /CIDFontType2 /BaseFont /"+base+" /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >>"+
		" /FontDescriptor "+ref(fdID)+" /CIDToGIDMap /Identity /DW 1000 /W ["+strings.TrimSpace(w.String())+"] >>", nil, "")

	var cm strings.Builder
	cm.WriteString("/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n" +
		"/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def\n" +
		"/CMapName /Adobe-Identity-UCS def\n/CMapType 2 def\n1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n")
	for start := 0; start < len(gids); start += 100 {
		end := min(start+100, len(gids))
		cm.WriteString(strconv.Itoa(end-start) + " beginbfchar\n")
		for _, g := range gids[start:end] {
			cm.WriteString(fmt.Sprintf("<%04X> <%s>\n", g, utf16HexDigits(cf.rune[g])))
		}
		cm.WriteString("endbfchar\n")
	}
	cm.WriteString("endcmap\nCMapName currentdict /CMap defineresource pop\nend\nend\n")
	z.Reset()
	zw = zlib.NewWriter(&z)
	zw.Write([]byte(cm.String()))
	zw.Close()
	tuID := p.newID()
	p.obj(tuID, "<< /Filter /FlateDecode /Length "+strconv.Itoa(z.Len())+" >>\nstream\n", z.Bytes(), "\nendstream")

	id := p.newID()
	p.obj(id, "<< /Type /Font /Subtype /Type0 /BaseFont /"+base+" /Encoding /Identity-H /DescendantFonts ["+ref(cidID)+"] /ToUnicode "+ref(tuID)+" >>", nil, "")
	return id, nil
}
