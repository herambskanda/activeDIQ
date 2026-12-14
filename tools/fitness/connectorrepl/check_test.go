package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/tools/fitness/internal/boundtest"
)

const replDir = "internal/connector/ad/replxml"

const cleanParse = `package replxml

import (
	"bytes"
	"encoding/xml"
)

func parse(b []byte) error {
	d := xml.NewDecoder(bytes.NewReader(b))
	d.Strict = true
	for {
		tok, err := d.Token()
		if err != nil {
			return err
		}
		switch tok.(type) {
		case xml.Directive:
			return errDirective
		}
	}
}

var errDirective error
`

const cleanFuzz = `package replxml

import "testing"

func FuzzDecodeNeighbors(f *testing.F)     { f.Fuzz(func(t *testing.T, b []byte) {}) }
func FuzzDecodePendingOps(f *testing.F)    { f.Fuzz(func(t *testing.T, b []byte) {}) }
func FuzzDecodeFailures(f *testing.F)      { f.Fuzz(func(t *testing.T, b []byte) {}) }
func FuzzDecodeAttrMetaData(f *testing.F)  { f.Fuzz(func(t *testing.T, b []byte) {}) }
func FuzzDecodeValueMetaData(f *testing.F) { f.Fuzz(func(t *testing.T, b []byte) {}) }
`

// tree writes a clean fixture repository and returns its root. edit may change files first.
func tree(t *testing.T, edit map[string]string) Config {
	t.Helper()
	root := t.TempDir()
	files := map[string]string{
		"go.mod":                                   "module fx\n\ngo 1.22\n",
		replDir + "/parse.go":                      cleanParse,
		replDir + "/fuzz_test.go":                  cleanFuzz,
		"internal/connector/ad/ad.go":              "package ad\n\nconst x = 1\n",
		"internal/agent/render.go":                 "package agent\n\nimport _ \"encoding/xml\"\n",
		"tools/fitness/connectorrepl/xmlusers.txt": "# allow-list\ninternal/agent/render.go | event XML from the agent host\n",
		"knowledge/development/architecture/connector-contract.md": "RX1 allow-list: internal/agent/render.go\n",
	}
	for k, v := range edit {
		if v == "\x00delete" {
			delete(files, k)
			continue
		}
		files[k] = v
	}
	for k, v := range files {
		p := filepath.Join(root, k)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return DefaultConfig(root)
}

func static(c Config) []Violation {
	var vs []Violation
	vs = append(vs, CheckRX1(c)...)
	vs = append(vs, CheckRX2(c)...)
	vs = append(vs, CheckRX4Static(c)...)
	vs = append(vs, CheckRX6Static(c)...)
	return vs
}

func has(vs []Violation, rule, sub string) bool {
	for _, v := range vs {
		if v.Rule == rule && strings.Contains(v.String(), sub) && strings.Contains(v.String(), "["+rule+"]") {
			return true
		}
	}
	return false
}

func TestCleanFixturePasses(t *testing.T) {
	if vs := static(tree(t, nil)); len(vs) != 0 {
		t.Fatalf("clean fixture: %v", vs)
	}
}

// The real tree passes (static half; the bound tests and fuzz run in the job).
func TestRealTreeStaticPasses(t *testing.T) {
	if vs := static(DefaultConfig("../../..")); len(vs) != 0 {
		t.Fatalf("the repository violates RX1/RX2/RX4/RX6: %v", vs)
	}
}

func TestRX1(t *testing.T) {
	// A PR that parses XML outside replxml and is not on the list fails.
	vs := static(tree(t, map[string]string{"internal/connector/replstatus/x.go": "package replstatus\n\nimport \"encoding/xml\"\n\nvar _ xml.Name\n"}))
	if !has(vs, "RX1", "internal/connector/replstatus/x.go") {
		t.Errorf("unlisted importer: %v", vs)
	}
	// Aliased and blank imports count.
	vs = static(tree(t, map[string]string{"internal/y/y.go": "package y\n\nimport x \"encoding/xml\"\n\nvar _ x.Name\n"}))
	if !has(vs, "RX1", "internal/y/y.go") {
		t.Errorf("aliased importer: %v", vs)
	}
	// Listed in xmlusers.txt but the contract page is not amended.
	vs = static(tree(t, map[string]string{
		"internal/y/y.go":                          "package y\n\nimport _ \"encoding/xml\"\n",
		"tools/fitness/connectorrepl/xmlusers.txt": "internal/agent/render.go | a\ninternal/y/y.go | b\n",
	}))
	if !has(vs, "RX1", "does not name it") {
		t.Errorf("list without page amendment: %v", vs)
	}
	// Listed, page amended: passes.
	vs = static(tree(t, map[string]string{
		"internal/y/y.go":                                          "package y\n\nimport _ \"encoding/xml\"\n",
		"tools/fitness/connectorrepl/xmlusers.txt":                 "internal/agent/render.go | a\ninternal/y/y.go | b\n",
		"knowledge/development/architecture/connector-contract.md": "internal/agent/render.go internal/y/y.go\n",
	}))
	if len(vs) != 0 {
		t.Errorf("listed and amended must pass: %v", vs)
	}
	// The parser tree's exemption is one file, not a package: a second file beside it fails (M2c-F5 S3).
	vs = static(tree(t, map[string]string{
		"internal/migrationparser/formats/xlsxxml.go":              "package formats\n\nimport _ \"encoding/xml\"\n",
		"internal/migrationparser/formats/other.go":                "package formats\n\nimport _ \"encoding/xml\"\n",
		"tools/fitness/connectorrepl/xmlusers.txt":                 "internal/agent/render.go | a\ninternal/migrationparser/formats/xlsxxml.go | b\n",
		"knowledge/development/architecture/connector-contract.md": "internal/agent/render.go internal/migrationparser/formats/xlsxxml.go\n",
	}))
	if !has(vs, "RX1", "formats/other.go") || has(vs, "RX1", "xlsxxml.go imports") {
		t.Errorf("a second importer beside the exempt file: %v", vs)
	}
	// A stale entry fails.
	vs = static(tree(t, map[string]string{"internal/agent/render.go": "package agent\n"}))
	if !has(vs, "RX1", "no longer imports") {
		t.Errorf("stale entry: %v", vs)
	}
	// An entry with no reason fails.
	vs = static(tree(t, map[string]string{"tools/fitness/connectorrepl/xmlusers.txt": "internal/agent/render.go\n"}))
	if !has(vs, "RX1", "both are required") {
		t.Errorf("no reason: %v", vs)
	}
	// Test files do not count.
	vs = static(tree(t, map[string]string{"internal/z/z_test.go": "package z\n\nimport _ \"encoding/xml\"\n"}))
	if len(vs) != 0 {
		t.Errorf("a test file importing encoding/xml is not RX1: %v", vs)
	}
}

func TestRX2(t *testing.T) {
	for _, imp := range denyImports {
		src := strings.Replace(cleanParse, "\t\"bytes\"\n", "\t\"bytes\"\n\t_ \""+imp+"\"\n", 1)
		if !has(static(tree(t, map[string]string{replDir + "/parse.go": src})), "RX2", "deny list") {
			t.Errorf("import %q not caught", imp)
		}
	}
	bad := map[string]string{
		"no Strict":           strings.Replace(cleanParse, "	d.Strict = true\n", "", 1),
		"Strict false":        strings.Replace(cleanParse, "d.Strict = true", "d.Strict = false", 1),
		"CharsetReader set":   strings.Replace(cleanParse, "	d.Strict = true\n", "	d.Strict = true\n	d.CharsetReader = nil\n	d.CharsetReader = f\n", 1) + "\nvar f func(string, io.Reader) (io.Reader, error)\n",
		"Entity set":          strings.Replace(cleanParse, "	d.Strict = true\n", "	d.Strict = true\n	d.Entity = xml.HTMLEntity\n", 1),
		"Directive not final": strings.Replace(cleanParse, "return errDirective", "_ = errDirective", 1),
		"no Directive case":   strings.Replace(cleanParse, "case xml.Directive:", "case xml.Comment:", 1),
		"unassigned decoder":  strings.Replace(cleanParse, "	d := xml.NewDecoder(bytes.NewReader(b))\n	d.Strict = true\n", "	d := other(xml.NewDecoder(bytes.NewReader(b)))\n	d.Strict = true\n", 1) + "\nfunc other(d *xml.Decoder) *xml.Decoder { return d }\n",
	}
	for name, src := range bad {
		if !has(static(tree(t, map[string]string{replDir + "/parse.go": src})), "RX2", "") {
			t.Errorf("RX2 missed: %s", name)
		}
	}
	// No decoder at all is a failure, not a pass.
	if !has(static(tree(t, map[string]string{replDir + "/parse.go": "package replxml\n"})), "RX2", "vacuously") {
		t.Error("an empty decoder package passed")
	}
}

func TestRX4Static(t *testing.T) {
	for _, tgt := range DefaultConfig("").FuzzTargets {
		src := strings.Replace(cleanFuzz, "func "+tgt+"(", "func Not"+tgt+"(", 1)
		if !has(static(tree(t, map[string]string{replDir + "/fuzz_test.go": src})), "RX4", tgt+" is missing") {
			t.Errorf("missing %s not caught", tgt)
		}
	}
	skipped := strings.Replace(cleanFuzz, "f.Fuzz(func(t *testing.T, b []byte) {}) }\nfunc FuzzDecodePendingOps", "f.Skip(\"later\") }\nfunc FuzzDecodePendingOps", 1)
	if !has(static(tree(t, map[string]string{replDir + "/fuzz_test.go": skipped})), "RX4", "Skip") {
		t.Error("a skipped target passed")
	}
}

func TestRX6Static(t *testing.T) {
	for _, w := range []string{"repsFrom", "msDS-ReplRepsTo", "REPSTO"} {
		vs := static(tree(t, map[string]string{"internal/connector/ad/ad.go": "package ad\n\nvar attr = \"" + w + "\"\n"}))
		if !has(vs, "RX6", "internal/connector/ad/ad.go:3") {
			t.Errorf("%s not caught: %v", w, vs)
		}
	}
	// A test file may name them.
	vs := static(tree(t, map[string]string{"internal/connector/ad/ad_test.go": "package ad\n\nvar attr = \"repsFrom\"\n"}))
	if len(vs) != 0 {
		t.Errorf("test file: %v", vs)
	}
}

func ev(action, pkg, test string) string {
	return `{"Action":"` + action + `","Package":"` + pkg + `","Test":"` + test + `"}`
}

func recorded(lines ...string) boundtest.Runner {
	return func(context.Context, string, []string, []string) ([]byte, error) {
		return []byte(strings.Join(lines, "\n") + "\n"), nil
	}
}

// RX3 and RX6 bound tests, and the RX4 replay and RX5 count tests: absent, failed or skipped fails;
// all passing is clean.
func TestBoundTests(t *testing.T) {
	c := DefaultConfig("")
	var all []boundtest.Test = append(bound(c), replayTests(c)...)
	passing := func(skip func(boundtest.Test) string) []string {
		var l []string
		for _, b := range all {
			pkg := strings.TrimPrefix(b.Pkgs[0], "./")
			act := "pass"
			if skip != nil {
				act = skip(b)
			}
			l = append(l, ev("run", pkg, b.Name), ev(act, pkg, b.Name))
		}
		return l
	}
	vs, err := RunBound(context.Background(), c, recorded(passing(nil)...))
	if err != nil || len(vs) != 0 {
		t.Fatalf("all passing: %v %v", vs, err)
	}
	for _, rule := range []string{"RX3", "RX4", "RX5", "RX6"} {
		for _, bad := range []string{"fail", "skip"} {
			vs, _ := RunBound(context.Background(), c, recorded(passing(func(b boundtest.Test) string {
				if b.Check == rule {
					return bad
				}
				return "pass"
			})...))
			if !has(vs, rule, "") {
				t.Errorf("%s with a %s bound test not reported: %v", rule, bad, vs)
			}
		}
		// absent
		var l []string
		for _, b := range all {
			if b.Check != rule {
				pkg := strings.TrimPrefix(b.Pkgs[0], "./")
				l = append(l, ev("run", pkg, b.Name), ev("pass", pkg, b.Name))
			}
		}
		vs, _ := RunBound(context.Background(), c, recorded(l...))
		if !has(vs, rule, "") {
			t.Errorf("%s with no bound test not reported: %v", rule, vs)
		}
	}
}

func TestNightlyIsTenMinutes(t *testing.T) {
	if fuzzDuration(60*time.Second, true) != 10*time.Minute || fuzzDuration(60*time.Second, false) != 60*time.Second {
		t.Fatal("PR is 60 s, nightly is 10 minutes per target")
	}
}

// RX4 seeded crash: a target that fails on a mutated input fails the run and names the written input.
func TestFuzzSeededCrashNamesTheInput(t *testing.T) {
	if testing.Short() {
		t.Skip("runs go test -fuzz")
	}
	c := tree(t, map[string]string{
		replDir + "/parse.go": "package replxml\n",
		replDir + "/fuzz_test.go": `package replxml

import "testing"

func FuzzCrash(f *testing.F) {
	f.Add([]byte("a"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 0 && b[0] != 'a' {
			t.Fatal("seeded crash")
		}
	})
}
func FuzzOK(f *testing.F) { f.Add([]byte("a")); f.Fuzz(func(t *testing.T, b []byte) {}) }
`,
	})
	c.FuzzTargets = []string{"FuzzOK", "FuzzCrash", "FuzzGone"}
	vs := Fuzz(context.Background(), c, 5*time.Second)
	if !has(vs, "RX4", "FuzzCrash") || !has(vs, "RX4", "testdata/fuzz/FuzzCrash/") || !has(vs, "RX4", "commit it") {
		t.Errorf("crash not named with its input: %v", vs)
	}
	if !has(vs, "RX4", "FuzzGone") {
		t.Errorf("a missing target must fail the run: %v", vs)
	}
	if has(vs, "RX4", "FuzzOK ") {
		t.Errorf("a clean target must pass: %v", vs)
	}
	if _, err := os.Stat(filepath.Join(c.Root, replDir, "testdata", "fuzz", "FuzzCrash")); err != nil {
		t.Errorf("crash input not written: %v", err)
	}
}
