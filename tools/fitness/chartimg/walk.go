package main

import (
	"io/fs"
	"os"
	"path/filepath"
)

func walkGo(dir string, f func(path string, b []byte)) error {
	return filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if d.IsDir() {
			if n := d.Name(); n == "testdata" || n == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		if filepath.Ext(p) == ".go" {
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			f(p, b)
		}
		return nil
	})
}
