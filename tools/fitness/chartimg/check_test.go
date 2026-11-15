package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, root, rel, body string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func anyContains(v []string, sub string) bool {
	for _, s := range v {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func TestCI1(t *testing.T) {
	good := t.TempDir()
	write(t, good, pkgDir+"/chart.go", "package chartimg\n\nimport (\n\t\"embed\"\n\t\"image/png\"\n\t\"golang.org/x/image/vector\"\n)\n\nvar _ embed.FS\nvar _ = png.Encode\nvar _ vector.Rasterizer\n")
	write(t, good, "internal/other/x.go", "package other\n\nimport \"fmt\"\n\nvar _ = fmt.Sprint\n")
	if v, active, err := CI1(good); err != nil || !active || len(v) != 0 {
		t.Fatalf("clean tree rejected: %v %v %v", v, active, err)
	}
	if v, active, _ := CI1(t.TempDir()); active || len(v) != 0 {
		t.Fatalf("missing package must be pending, got %v %v", active, v)
	}
	cases := []struct{ name, rel, body, want string }{
		{"os/exec", pkgDir + "/a.go", "package chartimg\n\nimport _ \"os/exec\"\n", `imports "os/exec"`},
		{"os", pkgDir + "/a.go", "package chartimg\n\nimport _ \"os\"\n", `imports "os"`},
		{"net/http", pkgDir + "/a.go", "package chartimg\n\nimport _ \"net/http\"\n", `imports "net/http"`},
		{"unsafe", pkgDir + "/a.go", "package chartimg\n\nimport _ \"unsafe\"\n", `imports "unsafe"`},
		{"cgo", pkgDir + "/a.go", "package chartimg\n\nimport \"C\"\n", `imports "C"`},
		{"chromedp", pkgDir + "/a.go", "package chartimg\n\nimport _ \"github.com/chromedp/chromedp\"\n", "chromedp"},
		{"goja", pkgDir + "/a.go", "package chartimg\n\nimport _ \"github.com/dop251/goja\"\n", "goja"},
		{"windows file", pkgDir + "/font_windows.go", "package chartimg\n", "OS- or architecture-specific"},
		{"arm64 file", pkgDir + "/raster_arm64.go", "package chartimg\n", "OS- or architecture-specific"},
		{"build tag", pkgDir + "/a.go", "//go:build linux\n\npackage chartimg\n", "build constraint"},
		{"system font", pkgDir + "/a.go", "package chartimg\n\nconst p = \"/usr/share/fonts/truetype\"\n", "system font"},
		{"windows fonts", pkgDir + "/a.go", "package chartimg\n\nconst p = `C:\\Windows\\Fonts`\n", "system font"},
		{"second renderer", "internal/platform/export/pdf.go", "package export\n\nimport _ \"golang.org/x/image/vector\"\n", "outside " + pkgDir},
	}
	for _, c := range cases {
		root := t.TempDir()
		write(t, root, pkgDir+"/ok.go", "package chartimg\n")
		write(t, root, c.rel, c.body)
		v, _, err := CI1(root)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if !anyContains(v, c.want) {
			t.Errorf("%s: want a violation containing %q, got %v", c.name, c.want, v)
		}
	}
	// Test files inside the package may use os (they write CHARTIMG_OUT); production files may not.
	root := t.TempDir()
	write(t, root, pkgDir+"/ok.go", "package chartimg\n")
	write(t, root, pkgDir+"/corpus_test.go", "package chartimg\n\nimport _ \"os\"\n")
	if v, _, _ := CI1(root); len(v) != 0 {
		t.Errorf("os in a test file must be allowed: %v", v)
	}
}

// fixture writes a corpus output directory; shift perturbs every case's first pixel.
func fixture(t *testing.T, goVer string, shift uint8, skip string) string {
	t.Helper()
	dir := t.TempDir()
	m := Manifest{Go: goVer, GOOS: "linux", GOARC: "amd64", Cases: map[string]Case{}}
	for _, n := range RequiredCases() {
		if n == skip {
			continue
		}
		img := image.NewRGBA(image.Rect(0, 0, 40, 30))
		for y := 0; y < 30; y++ {
			for x := 0; x < 40; x++ {
				img.Set(x, y, color.RGBA{uint8(x * 5), uint8(y * 7), 90, 255})
			}
		}
		img.Pix[0] += shift
		f, _ := os.Create(filepath.Join(dir, n+".png"))
		png.Encode(f, img)
		f.Close()
		m.Cases[n] = Case{W: 40, H: 30, SHA256: pixelHash(img)}
	}
	b, _ := json.Marshal(m)
	os.WriteFile(filepath.Join(dir, "manifest.json"), b, 0o644)
	return dir
}

func TestCI3Exact(t *testing.T) {
	a := fixture(t, "go1.27.3", 0, "")
	if v, _, err := Compare(a, fixture(t, "go1.27.3", 0, ""), ModeExact); err != nil || len(v) != 0 {
		t.Fatalf("identical rejected: %v %v", v, err)
	}
	// One unit of one channel in one pixel is already a failure for windows vs linux amd64.
	v, _, _ := Compare(a, fixture(t, "go1.27.3", 1, ""), ModeExact)
	if !anyContains(v, "pixels differ") {
		t.Errorf("1/255 drift passed exact mode: %v", v)
	}
	v, _, _ = Compare(a, fixture(t, "go1.27.4", 0, ""), ModeExact)
	if !anyContains(v, "Go version differs") {
		t.Errorf("Go version skew passed: %v", v)
	}
	v, _, _ = Compare(a, fixture(t, "go1.27.3", 0, "pie__wide-glyph"), ModeExact)
	if !anyContains(v, "corpus case missing: pie__wide-glyph") {
		t.Errorf("missing case passed: %v", v)
	}
}

func TestCI3Arm64(t *testing.T) {
	a := fixture(t, "go1.27.3", 0, "")
	// A 2/255 difference in one pixel per image is inside the tolerance.
	if v, r, err := Compare(a, fixture(t, "go1.27.3", 2, ""), ModeArm64); err != nil || len(v) != 0 || r.WorstMaxDiff != 2 {
		t.Fatalf("2/255 rejected: %v %v %+v", v, err, r)
	}
	// 17/255 anywhere is over the hard limit.
	v, _, _ := Compare(a, fixture(t, "go1.27.3", 17, ""), ModeArm64)
	if !anyContains(v, "> 16") {
		t.Errorf("17/255 passed: %v", v)
	}
	// 3..16/255 is allowed only on <= 0.1 % of pixels: 1 of 1200 pixels is 0.083 %, ok; two are 0.17 %, not.
	if v, _, _ := Compare(a, fixture(t, "go1.27.3", 5, ""), ModeArm64); len(v) != 0 {
		t.Errorf("one px of 1200 at 5/255 rejected: %v", v)
	}
	b := fixture(t, "go1.27.3", 0, "")
	for _, n := range RequiredCases() {
		p := filepath.Join(b, n+".png")
		f, _ := os.Open(p)
		img, _ := png.Decode(f)
		f.Close()
		rgba := image.NewRGBA(img.Bounds())
		for y := 0; y < 30; y++ {
			for x := 0; x < 40; x++ {
				rgba.Set(x, y, img.At(x, y))
			}
		}
		rgba.Pix[0] += 5
		rgba.Pix[4] += 5
		f, _ = os.Create(p)
		png.Encode(f, rgba)
		f.Close()
		mf := filepath.Join(b, "manifest.json")
		m, _ := LoadManifest(b)
		c := m.Cases[n]
		c.SHA256 = pixelHash(rgba)
		m.Cases[n] = c
		bb, _ := json.Marshal(m)
		os.WriteFile(mf, bb, 0o644)
	}
	v, _, _ = Compare(a, b, ModeArm64)
	if !anyContains(v, "limit 0.1%") {
		t.Errorf("two px of 1200 over tolerance passed: %v", v)
	}
	// A manifest that lies about the pixels is caught.
	c := fixture(t, "go1.27.3", 0, "")
	m, _ := LoadManifest(c)
	x := m.Cases["bar__empty"]
	s := sha256.Sum256([]byte("lie"))
	x.SHA256 = hex.EncodeToString(s[:])
	m.Cases["bar__empty"] = x
	bb, _ := json.Marshal(m)
	os.WriteFile(filepath.Join(c, "manifest.json"), bb, 0o644)
	if v, _, _ := Compare(a, c, ModeExact); !anyContains(v, "manifest sha256 does not match") {
		t.Errorf("lying manifest passed: %v", v)
	}
}

func TestCI2Goldens(t *testing.T) {
	root := t.TempDir()
	gold := fixture(t, "go1.27.3", 0, "")
	copyDir(t, gold, filepath.Join(root, filepath.FromSlash(goldenRel)))
	if v, err := CI2(root, fixture(t, "go1.27.3", 0, "")); err != nil || len(v) != 0 {
		t.Fatalf("matching corpus rejected: %v %v", v, err)
	}
	if v, _ := CI2(root, fixture(t, "go1.27.3", 1, "")); !anyContains(v, "differ from the committed golden") {
		t.Errorf("pixel change passed: %v", v)
	}
	if v, _ := CI2(root, fixture(t, "go1.27.4", 0, "")); !anyContains(v, "pins go1.27.3") {
		t.Errorf("Go bump without regenerating goldens passed: %v", v)
	}
	if v, _ := CI2(t.TempDir(), fixture(t, "go1.27.3", 0, "")); !anyContains(v, "goldens missing") {
		t.Errorf("missing goldens passed: %v", v)
	}
}

func copyDir(t *testing.T, from, to string) {
	t.Helper()
	ents, _ := os.ReadDir(from)
	os.MkdirAll(to, 0o755)
	for _, e := range ents {
		b, _ := os.ReadFile(filepath.Join(from, e.Name()))
		os.WriteFile(filepath.Join(to, e.Name()), b, 0o644)
	}
}

func TestFonts(t *testing.T) {
	root := t.TempDir()
	if _, active := Fonts(root); active {
		t.Fatal("no fonts dir must be pending")
	}
	files := map[string]string{"PlexSans-Regular.ttf": "a", "PlexSans-SemiBold.ttf": "b", "PlexMono-Regular.ttf": "c"}
	var man string
	for n, c := range files {
		write(t, root, fontsRel+"/"+n, c)
		s := sha256.Sum256([]byte(c))
		man += hex.EncodeToString(s[:]) + "  " + n + "\n"
	}
	write(t, root, fontsRel+"/MANIFEST.sha256", man)
	write(t, root, fontsRel+"/OFL.txt", "SIL OPEN FONT LICENSE Version 1.1")
	if v, active := Fonts(root); !active || len(v) != 0 {
		t.Fatalf("clean fonts rejected: %v", v)
	}
	write(t, root, fontsRel+"/PlexMono-Regular.ttf", "tampered")
	if v, _ := Fonts(root); !anyContains(v, "unmodified upstream") {
		t.Errorf("modified font passed: %v", v)
	}
	write(t, root, fontsRel+"/PlexMono-Regular.ttf", "c")
	os.Remove(filepath.Join(root, fontsRel, "OFL.txt"))
	if v, _ := Fonts(root); !anyContains(v, "no OFL licence") {
		t.Errorf("missing OFL passed: %v", v)
	}
}

// A real corpus test in a throw-away module: CI4 must pass when the generic path matches and fail when it drifts.
func TestCI4(t *testing.T) {
	for _, drift := range []bool{false, true} {
		root := t.TempDir()
		write(t, root, "go.mod", "module fx\n\ngo 1.27\n")
		write(t, root, pkgDir+"/chart.go", "package chartimg\n\nfunc shift() uint8 { return 0 }\n")
		if drift {
			write(t, root, pkgDir+"/chart_noasm.go", "//go:build noasm\n\npackage chartimg\n\nfunc init() { shiftVal = 1 }\n")
		}
		write(t, root, pkgDir+"/vars.go", "package chartimg\n\nvar shiftVal uint8\n")
		write(t, root, pkgDir+"/corpus_test.go", corpusTestSrc)
		v, err := CI4(root, t.TempDir())
		if err != nil {
			t.Fatalf("drift=%v: %v", drift, err)
		}
		if drift != anyContains(v, "pixels differ") {
			t.Errorf("drift=%v: got %v", drift, v)
		}
	}
}

const corpusTestSrc = `package chartimg

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"image"
	"image/png"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestCorpus(t *testing.T) {
	out := os.Getenv("CHARTIMG_OUT")
	m := map[string]any{"go": runtime.Version(), "goos": runtime.GOOS, "goarch": runtime.GOARCH, "cases": map[string]any{}}
	cases := m["cases"].(map[string]any)
	for _, ty := range []string{"bar", "column", "line", "pie", "donut"} {
		for _, st := range []string{"empty", "single-group", "all-none", "groups-1000", "long-label", "markup-label", "wide-glyph"} {
			n := ty + "__" + st
			img := image.NewRGBA(image.Rect(0, 0, 8, 8))
			img.Pix[3] = 255
			img.Pix[0] = shiftVal
			f, _ := os.Create(filepath.Join(out, n+".png"))
			png.Encode(f, img)
			f.Close()
			h := sha256.New()
			h.Write(img.Pix)
			cases[n] = map[string]any{"w": 8, "h": 8, "sha256": hex.EncodeToString(h.Sum(nil))}
		}
	}
	b, _ := json.Marshal(m)
	os.WriteFile(filepath.Join(out, "manifest.json"), b, 0o644)
}
`

func TestCI5Present(t *testing.T) {
	root := t.TempDir()
	write(t, root, "internal/platform/export/x_test.go", "package export\n\nfunc TestChartimgCI5_PDFEqualsPNG(t *testing.T) {}\n")
	got, err := CI5Present(root)
	if err != nil || !got["TestChartimgCI5_PDFEqualsPNG"] || got["TestChartimgCI5_MailInlineEqualsPNG"] {
		t.Fatalf("got %v %v", got, err)
	}
}
