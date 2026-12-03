package pdf

import (
	"bytes"
	"image/png"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"unicode"

	"github.com/skenzeriq/activediq/internal/platform/export"
	"github.com/skenzeriq/activediq/internal/platform/export/pdf/pdftest"
)

const cjkSample = "漢字 日本語 ひらがな カタカナ 简体中文 한국어 Привет ñ"

// TestFacesParse: both shipped faces load, and cover what the ticket promises.
func TestFacesParse(t *testing.T) {
	fs := loadFaces()
	for i, f := range fs {
		if f == nil {
			t.Fatalf("face %s did not parse", faceDefs[i].name)
		}
	}
	for _, r := range "漢字日本語ひらがなカタカナ简体中文" {
		if fs[0].cmap[r] == 0 {
			t.Errorf("SC lacks %q", r)
		}
	}
	for _, r := range "한국어가각" {
		if fs[1].cmap[r] == 0 {
			t.Errorf("KR lacks %q", r)
		}
	}
}

// TestEmbeddedGlyphs is the acceptance of T-1154 / PDF-13: CJK text is drawn from an embedded subset
// font (no fallback glyph), and extracted text equals the input.
func TestEmbeddedGlyphs(t *testing.T) {
	cols := []export.Column{{Label: "名前 Name"}}
	raw, rep := render(t, Options{Title: "報告書"}, cols, []export.Cell{export.Text(cjkSample)})
	if rep.Mapped != 0 {
		t.Errorf("Mapped = %d, want 0: every character has a glyph", rep.Mapped)
	}
	lines := extract(t, raw)
	if got := lines[len(lines)-1]; got != cjkSample {
		t.Errorf("extracted %q", got)
	}
	if lines[0] != "報告書" || lines[1] != "名前 Name" {
		t.Errorf("title/header lines = %q, %q", lines[0], lines[1])
	}
	d := pdftest.Parse(t, raw)
	var fontFiles, fallbacks int
	for _, o := range d.Objs {
		if strings.Contains(o.Dict, "/FontFile2") {
			fontFiles++
		}
		if strings.Contains(o.Dict, "/question") {
			fallbacks++
		}
	}
	if fontFiles != 2 || fallbacks != 0 {
		t.Errorf("font files = %d (want SC and KR), fallback fonts = %d", fontFiles, fallbacks)
	}
	// Only the used glyphs are embedded: the document is far smaller than either face.
	if len(raw) > 60_000 {
		t.Errorf("a few dozen glyphs produced %d bytes", len(raw))
	}
	// Plain text embeds nothing.
	cols, rows := oneCol("plain ñ")
	raw, _ = render(t, Options{}, cols, rows...)
	if bytes.Contains(raw, []byte("/FontFile2")) {
		t.Error("a font was embedded for text the standard font draws")
	}
}

// TestEmbeddedSharedGlyphIDs: two characters with one glyph id in a face cannot share a ToUnicode entry;
// the second takes the fallback path and both still extract exactly.
func TestEmbeddedSharedGlyphIDs(t *testing.T) {
	var pair []rune
	for _, r := range "⼀一⼁丨〇○⼂丶" { // radical / ideograph look-alikes
		pair = append(pair, r)
	}
	// Deterministic: walk code points in order and take the first two visible
	// graphic runes sharing a glyph id. Invisible/format runes (U+00AD …) are
	// neutralised to a visible marker by design and are not this test's subject.
	cmap := loadFaces()[0].cmap
	runes := make([]rune, 0, len(cmap))
	for r := range cmap {
		if unicode.IsGraphic(r) && !unicode.Is(unicode.Cf, r) {
			runes = append(runes, r)
		}
	}
	sort.Slice(runes, func(i, j int) bool { return runes[i] < runes[j] })
	seen := map[uint16]rune{}
	for _, r := range runes {
		g := cmap[r]
		if o, ok := seen[g]; ok {
			pair = append(pair, o, r)
			break
		}
		seen[g] = r
	}
	in := string(pair)
	cols, rows := oneCol(in)
	raw, _ := render(t, Options{}, cols, rows...)
	if got := extract(t, raw); got[len(got)-1] != in {
		t.Errorf("extracted %q, want %q", got[len(got)-1], in)
	}
}

// TestEmbeddedBold: a bold label (headers, About labels) over an embedded face is stroked, inside q/Q.
func TestEmbeddedBold(t *testing.T) {
	cols := []export.Column{{Label: "氏名"}}
	raw, _ := render(t, Options{}, cols, []export.Cell{export.Text("山田")})
	d := pdftest.Parse(t, raw)
	c := string(d.Objs[refsOf(t, d)].Stream)
	if !strings.Contains(c, "q 0 G ") || !strings.Contains(c, " 2 Tr ") || !strings.Contains(c, "\nQ\n") {
		t.Errorf("bold CJK header is not stroked:\n%s", c)
	}
	if got := extract(t, raw); got[0] != "氏名" || got[1] != "山田" {
		t.Errorf("extracted %q", got)
	}
}

func refsOf(t *testing.T, d *pdftest.Doc) int {
	t.Helper()
	page := d.Pages(t)[0]
	m := regexp.MustCompile(`/Contents (\d+) 0 R`).FindStringSubmatch(page.Dict)
	n := 0
	for _, ch := range m[1] {
		n = n*10 + int(ch-'0')
	}
	return n
}

// TestSubsetKeepsUsedOutlines: the subset keeps the used glyphs byte for byte and empties the rest.
func TestSubsetKeepsUsedOutlines(t *testing.T) {
	f := loadFaces()[0]
	used := []uint16{f.cmap['漢'], f.cmap['字']}
	out, err := f.subset(used)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) > 100_000 {
		t.Errorf("subset of 2 glyphs is %d bytes", len(out))
	}
	if be32(out, 0) != 0x00010000 {
		t.Error("not a TrueType file")
	}
	var glyf, loca []byte
	for i, n := 0, be16(out, 4); i < n; i++ {
		e := 12 + 16*i
		tab := out[be32(out, e+8) : be32(out, e+8)+be32(out, e+12)]
		switch string(out[e : e+4]) {
		case "glyf":
			glyf = tab
		case "loca":
			loca = tab
		}
	}
	for g := 0; g < f.numGlyphs; g++ {
		s, e := be32(loca, 4*g), be32(loca, 4*g+4)
		want := e - s
		if g == int(used[0]) || g == int(used[1]) {
			if !bytes.Equal(glyf[s:e], append(append([]byte(nil), f.glyphData(g)...), make([]byte, want-len(f.glyphData(g)))...)) {
				t.Errorf("glyph %d differs", g)
			}
		} else if want != 0 && g != 0 && !isComponentOf(f, used, g) {
			t.Errorf("unused glyph %d kept %d bytes", g, want)
		}
	}
}

func isComponentOf(f *ttf, used []uint16, g int) bool {
	for _, u := range used {
		ids, _ := components(f.glyphData(int(u)))
		for _, c := range ids {
			if c == g {
				return true
			}
		}
	}
	return false
}

// TestMalformedFont: truncated input is an error, never a panic.
func TestMalformedFont(t *testing.T) {
	for _, n := range []int{0, 11, 12, 100, 5000} {
		if _, err := parseTTF(notoSansSC[:n]); err == nil {
			t.Errorf("truncated to %d bytes parsed", n)
		}
	}
}

// TestRenderedGlyphs is the rendered check of T-1154: a real reader lists the font as embedded and
// rasterises ink where the CJK cell is, which a fallback "?" run of the same length would not match.
func TestRenderedGlyphs(t *testing.T) {
	ppm, err := exec.LookPath("pdftoppm")
	if err != nil {
		t.Skip("pdftoppm not installed")
	}
	cols := []export.Column{{Label: "Name"}}
	ink := func(v string) int {
		raw, _ := render(t, Options{}, cols, []export.Cell{export.Text(v)})
		dir := t.TempDir()
		in := filepath.Join(dir, "in.pdf")
		if err := os.WriteFile(in, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		if pf, err := exec.LookPath("pdffonts"); err == nil && strings.ContainsAny(v, "漢") {
			out, err := exec.Command(pf, in).CombinedOutput()
			if err != nil || !regexp.MustCompile(`NotoSansSC\s+CID TrueType\s+Identity-H\s+yes`).Match(out) {
				t.Errorf("pdffonts: %v\n%s", err, out)
			}
		}
		if out, err := exec.Command(ppm, "-png", "-r", "150", "-singlefile", in, filepath.Join(dir, "p")).CombinedOutput(); err != nil {
			t.Fatalf("pdftoppm: %v\n%s", err, out)
		}
		f, err := os.Open(filepath.Join(dir, "p.png"))
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		img, err := png.Decode(f)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		b := img.Bounds()
		for y := b.Min.Y; y < b.Max.Y; y++ {
			for x := b.Min.X; x < b.Max.X; x++ {
				r, g, bl, _ := img.At(x, y).RGBA()
				if r+g+bl < 3*0x6000 {
					n++
				}
			}
		}
		return n
	}
	base, cjk := ink(""), ink("漢字漢字漢字漢字")
	if cjk-base < 400 {
		t.Errorf("CJK cell added only %d dark pixels over an empty cell", cjk-base)
	}
}
