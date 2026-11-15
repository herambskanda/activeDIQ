package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const (
	pkgPath    = "./internal/platform/chartimg"
	goldenRel  = pkgDir + "/testdata/golden"
	fontsRel   = pkgDir + "/fonts"
	corpusTest = "^TestCorpus$"
	// genericTag selects x/image/vector's generic path (acc_other.go): `noasm` or `appengine`. On
	// every non-amd64 architecture the generic path is the only one (acc_amd64.go has no arm64 twin).
	genericTag = "noasm"
	outEnv     = "CHARTIMG_OUT"
)

// CI5Tests are the bound integration tests; each must exist and pass, none may be skipped.
var CI5Tests = []string{
	"TestChartimgCI5_PDFEqualsPNG",        // PDF-embedded chart pixels == PNG export pixels of the same run
	"TestChartimgCI5_MailInlineEqualsPNG", // mail inline image == PNG export pixels
	"TestChartimgCI5_MailHasInlineImage",  // a run with a chart never yields a mail without the inline image
}

// RunCorpus runs the package's corpus test, which writes manifest.json and <case>.png into out.
func RunCorpus(root, out, tags string) error {
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	abs, _ := filepath.Abs(out)
	args := []string{"test", "-count=1", "-run", corpusTest}
	if tags != "" {
		args = append(args, "-tags", tags)
	}
	args = append(args, pkgPath)
	cmd := exec.Command("go", args...)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), outEnv+"="+abs)
	var buf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &buf, &buf
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("corpus test failed (tags %q):\n%s", tags, buf.String())
	}
	return nil
}

// CI2 compares a corpus output directory with the committed goldens: same Go version, full corpus, same pixel hashes.
func CI2(root, out string) ([]string, error) {
	g, err := LoadManifest(filepath.Join(root, filepath.FromSlash(goldenRel)))
	if err != nil {
		return []string{"CI2 committed goldens missing: " + err.Error()}, nil
	}
	m, err := LoadManifest(out)
	if err != nil {
		return nil, err
	}
	var v []string
	if m.Go != g.Go {
		v = append(v, fmt.Sprintf("CI2 golden manifest pins %s but this run used %s: regenerate goldens deliberately in a reviewed change", g.Go, m.Go))
	}
	for _, x := range MissingCases(g) {
		v = append(v, "CI2 golden corpus case missing: "+x)
	}
	for _, x := range MissingCases(m) {
		v = append(v, "CI2 rendered corpus case missing: "+x)
	}
	names := make([]string, 0, len(g.Cases))
	for n := range g.Cases {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		c, ok := m.Cases[n]
		if ok && c.SHA256 != g.Cases[n].SHA256 {
			v = append(v, fmt.Sprintf("CI2 %s: rendered pixels differ from the committed golden (sha256 %.12s, golden %.12s)", n, c.SHA256, g.Cases[n].SHA256))
		}
	}
	return v, nil
}

// CI4 runs the corpus on the default build and on the generic rasteriser path and demands identical pixels.
func CI4(root, tmp string) ([]string, error) {
	a, b := filepath.Join(tmp, "default"), filepath.Join(tmp, "generic")
	if err := RunCorpus(root, a, ""); err != nil {
		return nil, err
	}
	if err := RunCorpus(root, b, genericTag); err != nil {
		return nil, err
	}
	v, _, err := Compare(a, b, ModeExact)
	for i := range v {
		v[i] = strings.Replace(v[i], "CI3", "CI4 default vs generic (-tags "+genericTag+")", 1)
	}
	return v, err
}

var ci5Func = regexp.MustCompile(`(?m)^func (TestChartimgCI5_\w+)\(`)

// CI5Present reports which bound tests exist under internal/ (a missing one is pending, not a pass).
func CI5Present(root string) (map[string]bool, error) {
	found := map[string]bool{}
	err := walkGo(filepath.Join(root, "internal"), func(path string, b []byte) {
		if !strings.HasSuffix(path, "_test.go") {
			return
		}
		for _, m := range ci5Func.FindAllSubmatch(b, -1) {
			found[string(m[1])] = true
		}
	})
	return found, err
}

type testEvent struct{ Action, Test string }

// CI5 runs the bound tests with -json and requires each to pass and not skip.
func CI5(root string) ([]string, error) {
	cmd := exec.Command("go", "test", "-count=1", "-json", "-run", "^("+strings.Join(CI5Tests, "|")+")$", "./internal/...")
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
	var v []string
	for _, t := range CI5Tests {
		switch res[t] {
		case "pass":
		case "":
			v = append(v, "CI5 "+t+": did not run")
		default:
			v = append(v, "CI5 "+t+": "+res[t])
		}
	}
	if runErr != nil && len(v) == 0 {
		v = append(v, "CI5 go test failed: "+errb.String())
	}
	return v, nil
}

// Fonts checks the Plex files against fonts/MANIFEST.sha256 and the OFL text (ADR-0014 CI5, last clause).
// active is false while the fonts directory does not exist.
func Fonts(root string) (v []string, active bool) {
	dir := filepath.Join(root, filepath.FromSlash(fontsRel))
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, false
	}
	want := map[string]string{}
	if b, err := os.ReadFile(filepath.Join(dir, "MANIFEST.sha256")); err != nil {
		v = append(v, "CI5 "+fontsRel+"/MANIFEST.sha256 missing")
	} else {
		for _, l := range strings.Split(string(b), "\n") {
			if f := strings.Fields(l); len(f) == 2 {
				want[f[1]] = strings.ToLower(f[0])
			}
		}
	}
	ttf, ofl := 0, 0
	for _, e := range ents {
		n := e.Name()
		switch {
		case strings.HasSuffix(strings.ToLower(n), ".ttf"):
			ttf++
			b, _ := os.ReadFile(filepath.Join(dir, n))
			s := sha256.Sum256(b)
			if w, ok := want[n]; !ok {
				v = append(v, "CI5 font "+n+" is not in MANIFEST.sha256")
			} else if w != hex.EncodeToString(s[:]) {
				v = append(v, "CI5 font "+n+": sha256 differs from MANIFEST.sha256 (fonts must be the unmodified upstream files)")
			}
			delete(want, n)
		case strings.HasPrefix(strings.ToUpper(n), "OFL"):
			b, _ := os.ReadFile(filepath.Join(dir, n))
			if bytes.Contains(bytes.ToUpper(b), []byte("SIL OPEN FONT LICENSE")) {
				ofl++
			}
		}
	}
	for n := range want {
		v = append(v, "CI5 MANIFEST.sha256 lists "+n+" but the file is missing")
	}
	if ttf < 3 {
		v = append(v, fmt.Sprintf("CI5 %s holds %d TTF files, ADR-0014 decision 4 needs Plex Sans 400/600 and Plex Mono 400", fontsRel, ttf))
	}
	if ofl == 0 {
		v = append(v, "CI5 "+fontsRel+": no OFL licence text beside the fonts")
	}
	sort.Strings(v)
	return v, true
}
