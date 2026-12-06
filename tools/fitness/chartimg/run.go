package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

const (
	pkgPath   = "./internal/platform/chartimg"
	goldenRel = pkgDir + "/testdata/golden.json"
	dumpEnv   = "CHARTIMG_DUMP"
	// genericTag selects x/image/vector's generic path (acc_other.go, `!amd64 || appengine || !gc || noasm`).
	genericTag = "noasm"
)

// Bound names the integration tests CI5 requires to exist, pass and not skip. They are the package's real tests.
type Bound struct{ Pkg, Test string }

var CI5Tests = []Bound{
	{"./internal/platform/export/pdf", "TestChartPixelsEqualRenderer"},      // PDF image pixels == renderer pixels
	{"./internal/platform/export/pdf", "TestNoChartNoImage"},                // no chart, no image
	{"./internal/platform/export/chartpng", "TestWritePNGWithFooter"},       // PNG export goes through the renderer
	{"./internal/platform/chartimg", "TestPNGDecodesToRGBA"},                // PNG bytes == RGBA pixels
	{"./internal/platform/chartimg", "TestFontFilesPinned"},                 // Plex files unmodified, OFL texts present
	{"./internal/platform/notify/mail", "TestChartIsInlineNotAttached"},     // mail: the PNG is inline, referenced, not attached
	{"./internal/platform/notify/mail", "TestChartWithAttachmentKeepsBoth"}, // mail: chart and attachment coexist
}

// Meta describes one dump directory; the tool writes it next to the package's .rgba files.
type Meta struct {
	Go     string `json:"go"`
	GOOS   string `json:"goos"`
	GOARCH string `json:"goarch"`
	Tags   string `json:"tags,omitempty"`
}

// CaseFile is the file name TestDump gives a case: slashes become underscores (diff_test.go caseFile).
func CaseFile(name string) string { return strings.ReplaceAll(name, "/", "_") + ".rgba" }

// RunOpts selects the build for Dump.
type RunOpts struct {
	Tags   string
	GOARCH string // empty = native
	Exec   string // `go test -exec` program, e.g. qemu-aarch64-static
}

func goEnv(root, key string, env []string) (string, error) {
	c := exec.Command("go", "env", key)
	c.Dir, c.Env = root, env
	b, err := c.Output()
	return strings.TrimSpace(string(b)), err
}

// DumpTo runs the package's own TestDump, which writes one <case>.rgba per corpus case into out, and records meta.json.
func DumpTo(root, out string, o RunOpts) error {
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	abs, _ := filepath.Abs(out)
	env := os.Environ()
	if o.GOARCH != "" {
		env = append(env, "GOARCH="+o.GOARCH, "CGO_ENABLED=0")
	}
	args := []string{"test", "-count=1", "-run", "^TestDump$"}
	if o.Tags != "" {
		args = append(args, "-tags", o.Tags)
	}
	if o.Exec != "" {
		args = append(args, "-exec", o.Exec)
	}
	args = append(args, pkgPath)
	cmd := exec.Command("go", args...)
	cmd.Dir, cmd.Env = root, append(env, dumpEnv+"="+abs)
	var buf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &buf, &buf
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("TestDump failed (%+v):\n%s", o, buf.String())
	}
	var m Meta
	var err error
	for k, p := range map[string]*string{"GOVERSION": &m.Go, "GOOS": &m.GOOS, "GOARCH": &m.GOARCH} {
		if *p, err = goEnv(root, k, env); err != nil {
			return err
		}
	}
	m.Tags = o.Tags
	b, _ := json.Marshal(m)
	return os.WriteFile(filepath.Join(out, "meta.json"), b, 0o644)
}

// golden is testdata/golden.json: sha256 of each case's RGBA pixels, recorded on amd64 (go_version is "<go> <arch>").
type golden struct {
	GoVersion string            `json:"go_version"`
	Pixels    map[string]string `json:"sha256_rgba"`
}

func loadGolden(root string) (*golden, error) {
	b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(goldenRel)))
	if err != nil {
		return nil, err
	}
	var g golden
	if err := json.Unmarshal(b, &g); err != nil {
		return nil, fmt.Errorf("%s: %w", goldenRel, err)
	}
	return &g, nil
}

// CI2 compares a dump directory with the committed goldens: same Go version, exactly the golden cases, same pixel hashes.
// It judges amd64 dumps only; other architectures are judged by CI3's tolerance against an amd64 dump.
func CI2(root string, d *Dump) ([]string, error) {
	g, err := loadGolden(root)
	if err != nil {
		return []string{"CI2 committed goldens missing or unreadable: " + err.Error()}, nil
	}
	var v []string
	if want := d.Meta.Go + " " + d.Meta.GOARCH; g.GoVersion != want {
		v = append(v, fmt.Sprintf("CI2 golden pins %q but this run is %q: regenerate goldens deliberately (-update) in a reviewed change", g.GoVersion, want))
	}
	want := map[string]string{}
	for n, h := range g.Pixels {
		want[CaseFile(n)] = h
	}
	names := make([]string, 0, len(want))
	for f := range want {
		names = append(names, f)
	}
	sort.Strings(names)
	for _, f := range names {
		c, ok := d.Cases[f]
		switch {
		case !ok:
			v = append(v, "CI2 corpus case not rendered: "+f)
		case c.SHA256 != want[f]:
			v = append(v, fmt.Sprintf("CI2 %s: rendered pixels differ from the committed golden (sha256 %.12s, golden %.12s)", f, c.SHA256, want[f]))
		}
	}
	for f := range d.Cases {
		if _, ok := want[f]; !ok {
			v = append(v, "CI2 rendered case has no golden: "+f)
		}
	}
	sort.Strings(v)
	return v, nil
}

// CI4 dumps the corpus on the default build (SSE4.1 assembly) and on the generic rasteriser path, which is the path
// linux/arm64 runs, and holds them to the ADR-0014 decision 9 arm64 bound: the two paths round coverage differently
// by up to 1/255 on a few pixels (observed), never beyond the bound.
func CI4(root, tmp string) ([]string, error) {
	a, b := filepath.Join(tmp, "default"), filepath.Join(tmp, "generic")
	if err := DumpTo(root, a, RunOpts{}); err != nil {
		return nil, err
	}
	if err := DumpTo(root, b, RunOpts{Tags: genericTag}); err != nil {
		return nil, err
	}
	v, _, err := Compare(a, b, ModeArm64)
	for i := range v {
		v[i] = strings.Replace(v[i], "CI3", "CI4 default vs generic (-tags "+genericTag+")", 1)
	}
	return v, err
}

type testEvent struct{ Action, Package, Test string }

// CI5 runs the bound tests with -json and requires each to exist, pass and not skip.
func CI5(root string) ([]string, error) {
	byPkg := map[string][]string{}
	for _, b := range CI5Tests {
		byPkg[b.Pkg] = append(byPkg[b.Pkg], b.Test)
	}
	pkgs := make([]string, 0, len(byPkg))
	for p := range byPkg {
		pkgs = append(pkgs, p)
	}
	sort.Strings(pkgs)
	var v []string
	for _, p := range pkgs {
		cmd := exec.Command("go", "test", "-count=1", "-json", "-run", "^("+strings.Join(byPkg[p], "|")+")$", p)
		cmd.Dir = root
		var out, errb bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errb
		runErr := cmd.Run()
		res := map[string]string{}
		sc := bufio.NewScanner(&out)
		sc.Buffer(make([]byte, 1<<20), 1<<24)
		for sc.Scan() {
			var e testEvent
			if json.Unmarshal(sc.Bytes(), &e) != nil || e.Test == "" {
				continue
			}
			switch e.Action {
			case "pass", "fail", "skip":
				res[e.Test] = e.Action
			}
		}
		bad := false
		for _, t := range byPkg[p] {
			switch res[t] {
			case "pass":
			case "":
				v, bad = append(v, "CI5 "+p+" "+t+": did not run (test missing or renamed)"), true
			default:
				v, bad = append(v, "CI5 "+p+" "+t+": "+res[t]), true
			}
		}
		if runErr != nil && !bad {
			v = append(v, "CI5 go test "+p+" failed: "+errb.String())
		}
	}
	return v, nil
}
