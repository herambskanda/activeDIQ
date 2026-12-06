package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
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
// fixture writes a dump directory in the package's real format: <case>.rgba files (names as diff_test.go caseFile
// gives them) plus meta.json. shift adds to one byte of the first pixel of every case.
func fixture(t *testing.T, goVer string, shift uint8, skip string) string {
	t.Helper()
	dir := t.TempDir()
	b, _ := json.Marshal(Meta{Go: goVer, GOOS: "linux", GOARCH: "amd64"})
	os.WriteFile(filepath.Join(dir, "meta.json"), b, 0o644)
	for _, n := range []string{"bar/normal", "bar/1000-groups", "donut/wide-glyph"} {
		if CaseFile(n) == skip {
			continue
		}
		pix := make([]byte, 40*30*4)
		for i := range pix {
			pix[i] = byte(i * 7)
		}
		pix[0] += shift
		os.WriteFile(filepath.Join(dir, CaseFile(n)), pix, 0o644)
	}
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
	v, _, _ = Compare(a, fixture(t, "go1.27.3", 0, CaseFile("donut/wide-glyph")), ModeExact)
	if !anyContains(v, "case only in "+a+": donut_wide-glyph.rgba") {
		t.Errorf("missing case passed: %v", v)
	}
}

func TestCI3Arm64(t *testing.T) {
	a := fixture(t, "go1.27.3", 0, "")
	// A 2/255 difference in one pixel is inside the tolerance.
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
	es, _ := os.ReadDir(b)
	for _, e := range es {
		if filepath.Ext(e.Name()) != ".rgba" {
			continue
		}
		p := filepath.Join(b, e.Name())
		pix, _ := os.ReadFile(p)
		pix[0] += 5
		pix[4] += 5
		os.WriteFile(p, pix, 0o644)
	}
	v, _, _ = Compare(a, b, ModeArm64)
	if !anyContains(v, "limit 0.1%") {
		t.Errorf("two px of 1200 over tolerance passed: %v", v)
	}
}

// goldenFor writes testdata/golden.json for the fixture's cases (what TestGolden -update writes).
func goldenFor(t *testing.T, root, dump, goVer string) {
	t.Helper()
	d, err := LoadDump(dump)
	if err != nil {
		t.Fatal(err)
	}
	g := golden{GoVersion: goVer, Pixels: map[string]string{}}
	for _, n := range []string{"bar/normal", "bar/1000-groups", "donut/wide-glyph"} {
		g.Pixels[n] = d.Cases[CaseFile(n)].SHA256
	}
	b, _ := json.Marshal(g)
	write(t, root, goldenRel, string(b))
}

func TestCI2Goldens(t *testing.T) {
	root := t.TempDir()
	goldenFor(t, root, fixture(t, "go1.27.3", 0, ""), "go1.27.3 amd64")
	load := func(shift uint8, goVer, skip string) *Dump {
		d, err := LoadDump(fixture(t, goVer, shift, skip))
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	if v, err := CI2(root, load(0, "go1.27.3", "")); err != nil || len(v) != 0 {
		t.Fatalf("matching corpus rejected: %v %v", v, err)
	}
	if v, _ := CI2(root, load(1, "go1.27.3", "")); !anyContains(v, "differ from the committed golden") {
		t.Errorf("pixel change passed: %v", v)
	}
	if v, _ := CI2(root, load(0, "go1.27.4", "")); !anyContains(v, `pins "go1.27.3 amd64"`) {
		t.Errorf("Go bump without regenerating goldens passed: %v", v)
	}
	if v, _ := CI2(root, load(0, "go1.27.3", CaseFile("bar/normal"))); !anyContains(v, "not rendered") {
		t.Errorf("dropped case passed: %v", v)
	}
	if v, _ := CI2(t.TempDir(), load(0, "go1.27.3", "")); !anyContains(v, "goldens missing") {
		t.Errorf("missing goldens passed: %v", v)
	}
}

// The real package, real format: its TestDump output, its golden.json and its bound tests. This is the test that
// catches the tool and the package drifting apart. Skipped only when run outside the repository.
func realRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	if st, e := statDir(filepath.Join(root, filepath.FromSlash(pkgDir))); e != nil || !st {
		t.Fatalf("%s not found from the test directory", pkgDir)
	}
	return root
}

func TestRealPackageDumpAndGoldens(t *testing.T) {
	root := realRoot(t)
	out := t.TempDir()
	if err := DumpTo(root, out, RunOpts{}); err != nil {
		t.Fatal(err)
	}
	d, err := LoadDump(out)
	if err != nil {
		t.Fatal(err)
	}
	g, err := loadGolden(root)
	if err != nil || len(g.Pixels) == 0 || len(d.Cases) != len(g.Pixels) {
		t.Fatalf("golden %v err %v, dump has %d cases", len(g.Pixels), err, len(d.Cases))
	}
	if runtime.GOARCH == "amd64" {
		if v, err := CI2(root, d); err != nil || len(v) != 0 {
			t.Fatalf("real corpus fails CI2: %v %v", v, err)
		}
		// A one-bit change in a real case must fail the same check.
		for f, c := range d.Cases {
			c.Pix[0] ^= 1
			h := sha256.Sum256(c.Pix)
			c.SHA256 = hex.EncodeToString(h[:])
			d.Cases[f] = c
			break
		}
		if v, _ := CI2(root, d); len(v) == 0 {
			t.Fatal("tampered real case passed CI2")
		}
	}
	// A dump compared with itself is exact; with the generic path it must be too (CI4 on the real package).
	if v, _, err := Compare(out, out, ModeExact); err != nil || len(v) != 0 {
		t.Fatalf("self-compare: %v %v", v, err)
	}
}

func TestRealPackageCI5(t *testing.T) {
	root := realRoot(t)
	if v, err := CI5(root); err != nil || len(v) != 0 {
		t.Fatalf("CI5 on the real tree: %v %v", v, err)
	}
	// A bound test that does not exist must fail, not pass silently.
	saved := CI5Tests
	defer func() { CI5Tests = saved }()
	CI5Tests = []Bound{{"./internal/platform/chartimg", "TestNoSuchBoundTest"}}
	if v, _ := CI5(root); !anyContains(v, "did not run") {
		t.Errorf("missing bound test passed: %v", v)
	}
}
