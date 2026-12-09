package main

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
)

// The ServiceNow stand-in (spec e2-10 FR-37, AC-37) is lab and CI code. It never ships.
const (
	modulePath  = "github.com/skenzeriq/activediq"
	standinDir  = "tools/snowstandin"
	snowtestDir = "internal/modules/itsm/servicenow/snowtest"
	contractDir = "internal/modules/itsm/servicenow/contract"
)

var standinDirs = []string{standinDir, snowtestDir, contractDir}

func within(dir, root string) bool { return dir == root || strings.HasPrefix(dir, root+"/") }

func inStandin(dir string) bool {
	for _, d := range standinDirs {
		if within(dir, d) {
			return true
		}
	}
	return false
}

// walkFiles calls fn for every regular file under root/top, with its slash path relative to root.
func walkFiles(root, top string, fn func(rel string, body []byte)) error {
	return fs.WalkDir(os.DirFS(root), top, func(rel string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == "node_modules" || d.Name() == "testdata" {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			return err
		}
		fn(rel, b)
		return nil
	})
}

// checkStandinNotShipped is itsm_standin_not_shipped: only tests and the stand-in itself import the stand-in (so
// no binary links it), the stand-in adds no third-party module, and no release input names it.
func checkStandinNotShipped(root string) []string {
	var v []string
	// Fail closed: a rule about code and manifests that moved would otherwise pass on nothing.
	for _, p := range []string{"cmd/server/main.go", standinDir + "/main.go", snowtestDir, "packaging", "tools/release", ".github/workflows/release.yml"} {
		if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(p))); err != nil {
			v = append(v, "itsm_standin_not_shipped: "+p+" is missing")
		}
	}
	for _, top := range []string{"cmd", "internal", "tools", "migrations"} {
		if _, err := os.Stat(filepath.Join(root, top)); err != nil {
			continue
		}
		err := walkFiles(root, top, func(rel string, body []byte) {
			if !strings.HasSuffix(rel, ".go") {
				return
			}
			f, err := parser.ParseFile(token.NewFileSet(), rel, body, parser.ImportsOnly)
			if err != nil {
				v = append(v, "itsm_standin_not_shipped: "+rel+": "+err.Error())
				return
			}
			dir, test := path.Dir(rel), strings.HasSuffix(rel, "_test.go")
			for _, imp := range f.Imports {
				p, err := strconv.Unquote(imp.Path.Value)
				if err != nil {
					v = append(v, "itsm_standin_not_shipped: "+rel+": "+err.Error())
					continue
				}
				local, isLocal := strings.CutPrefix(p, modulePath+"/")
				switch first, _, _ := strings.Cut(p, "/"); {
				case isLocal && inStandin(local) && !test && !inStandin(dir):
					v = append(v, "itsm_standin_not_shipped: "+rel+" imports the stand-in ("+local+"): only tests and the stand-in may")
				case !isLocal && inStandin(dir) && strings.Contains(first, "."):
					v = append(v, "itsm_standin_not_shipped: "+rel+" imports the third-party module "+p+": the stand-in is our own code on the standard library")
				}
			}
		})
		if err != nil {
			v = append(v, "itsm_standin_not_shipped: "+err.Error())
		}
	}
	for _, top := range []string{"packaging", "tools/release", "tools/wix", ".github/workflows/release.yml"} {
		if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(top))); err != nil {
			continue // the ones that must exist are checked above
		}
		err := walkFiles(root, top, func(rel string, body []byte) {
			for _, name := range []string{"snowstandin", "snowtest", "servicenow/contract"} {
				if strings.Contains(string(body), name) {
					v = append(v, "itsm_standin_not_shipped: release input "+rel+" names "+name)
				}
			}
		})
		if err != nil {
			v = append(v, "itsm_standin_not_shipped: "+err.Error())
		}
	}
	return v
}
