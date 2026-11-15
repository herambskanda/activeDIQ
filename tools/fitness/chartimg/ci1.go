package main

import (
	"fmt"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// pkgDir is the one package allowed to draw chart images (ADR-0014 decision 1).
const pkgDir = "internal/platform/chartimg"

// bannedImports are packages chartimg may not import (ADR-0014 CI1: no process, network, file, syscall,
// unsafe, cgo, browser or JS engine). An entry ending in "/" bans the whole subtree.
var bannedImports = []string{
	"os", "os/exec", "os/user", "net", "net/", "syscall", "unsafe", "C", "plugin", "io/ioutil",
	"golang.org/x/sys/", "github.com/chromedp/", "github.com/go-rod/", "github.com/playwright-community/",
	"github.com/dop251/goja", "github.com/robertkrimen/otto", "github.com/tdewolff/canvas",
	"github.com/fogleman/gg", "github.com/llgz/", "rogchap.com/v8go", "modernc.org/quickjs",
}

// rasterisers may be imported only inside pkgDir: drawing pixels anywhere else is a second renderer.
var rasterisers = []string{
	"golang.org/x/image/vector", "golang.org/x/image/font", "golang.org/x/image/draw",
	"golang.org/x/image/math/fixed", "github.com/tdewolff/canvas", "github.com/fogleman/gg",
	"github.com/ajstarks/svgo", "github.com/wcharczuk/go-chart", "github.com/vicanso/go-charts",
}

var (
	osFileSuffix = regexp.MustCompile(`_(windows|linux|darwin|freebsd|netbsd|openbsd|solaris|plan9|js|wasip1|amd64|arm64|386|arm|riscv64|ppc64le|s390x)(_test)?\.go$`)
	buildTagRe   = regexp.MustCompile(`^//\s*(go:build|\+build)\s`)
	fontPathRe   = regexp.MustCompile(`(?i)(/usr/share/fonts|/usr/local/share/fonts|/system/library/fonts|/library/fonts|windows\\+fonts|\\windows\\fonts|\.fonts|fontconfig|/etc/fonts)`)
)

func matches(imp string, list []string) bool {
	for _, b := range list {
		if imp == b || (strings.HasSuffix(b, "/") && strings.HasPrefix(imp, b)) || (!strings.HasSuffix(b, "/") && strings.HasPrefix(imp, b+"/") && b != "os" && b != "net") {
			return true
		}
	}
	return false
}

// CI1 returns one message per violation, sorted. active is false when pkgDir does not exist yet (pending).
func CI1(root string) (violations []string, active bool, err error) {
	pdir := filepath.Join(root, filepath.FromSlash(pkgDir))
	if st, e := statDir(pdir); e == nil && st {
		active = true
	}
	fset := token.NewFileSet()
	werr := filepath.WalkDir(root, func(path string, d fs.DirEntry, e error) error {
		if e != nil {
			return e
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			n := d.Name()
			if rel != "." && (strings.HasPrefix(n, ".") || n == "node_modules" || n == "vendor" || n == "testdata") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(rel, ".go") || strings.HasPrefix(rel, "tools/fitness/chartimg/") {
			return nil
		}
		inside := strings.HasPrefix(rel, pkgDir+"/")
		test := strings.HasSuffix(rel, "_test.go")
		f, e := parser.ParseFile(fset, path, nil, parser.ParseComments|parser.ImportsOnly)
		if e != nil {
			return fmt.Errorf("parse %s: %w", rel, e)
		}
		for _, im := range f.Imports {
			p, _ := strconv.Unquote(im.Path.Value)
			pos := fset.Position(im.Pos())
			switch {
			case inside && !test && matches(p, bannedImports):
				violations = append(violations, fmt.Sprintf("CI1 %s:%d: chartimg imports %q (no process, network, file, syscall, unsafe, cgo, browser or JS engine)", rel, pos.Line, p))
			case !inside && matches(p, rasterisers) && !strings.HasPrefix(rel, "tools/"):
				violations = append(violations, fmt.Sprintf("CI1 %s:%d: imports rasteriser %q outside %s: chart images are drawn only there", rel, pos.Line, p, pkgDir))
			}
		}
		if inside {
			if osFileSuffix.MatchString(rel) {
				violations = append(violations, fmt.Sprintf("CI1 %s: OS- or architecture-specific file name in chartimg (one code path on every profile)", rel))
			}
			for _, cg := range f.Comments {
				for _, c := range cg.List {
					if buildTagRe.MatchString(c.Text) && c.Pos() < f.Package {
						violations = append(violations, fmt.Sprintf("CI1 %s:%d: build constraint in chartimg: %s", rel, fset.Position(c.Pos()).Line, strings.TrimSpace(c.Text)))
					}
				}
			}
		}
		return nil
	})
	if werr != nil {
		return nil, active, werr
	}
	// System fonts: string scan of non-test sources inside the package.
	if active {
		werr = filepath.WalkDir(pdir, func(path string, d fs.DirEntry, e error) error {
			if e != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return e
			}
			b, e := readFile(path)
			if e != nil {
				return e
			}
			rel, _ := filepath.Rel(root, path)
			for i, line := range strings.Split(string(b), "\n") {
				if fontPathRe.MatchString(line) {
					violations = append(violations, fmt.Sprintf("CI1 %s:%d: refers to a system font location (fonts are go:embed only)", filepath.ToSlash(rel), i+1))
				}
			}
			return nil
		})
		if werr != nil {
			return nil, active, werr
		}
	}
	sort.Strings(violations)
	return violations, active, nil
}
