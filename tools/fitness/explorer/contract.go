package main

import (
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"go.yaml.in/yaml/v3"
)

const contractFile = "api/openapi/modules/directory.yaml"

type obj = map[string]any

// checkContract is the static half of EX3: the Explorer operations have only uuid path identifiers, and no
// schema they reach has a dn property.
func checkContract(root string, res *Result) error {
	add := func(rule, where, msg string) {
		res.Violations = append(res.Violations, Violation{"EX3", rule, contractFile + " " + where, msg})
	}
	raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(contractFile)))
	if errors.Is(err, fs.ErrNotExist) {
		add("contract-missing", "", "the contract of the Explorer operations is missing")
		return nil
	}
	if err != nil {
		return err
	}
	var doc obj
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return err
	}
	at := func(v any, keys ...string) any {
		for _, k := range keys {
			m, _ := v.(obj)
			v = m[k]
		}
		return v
	}
	// resolve follows a $ref from the document file, into this contract or another file of api/openapi.
	docs := map[string]obj{contractFile: doc}
	resolve := func(file, ref string) (any, string) {
		target, pointer, _ := strings.Cut(ref, "#/")
		if target != "" {
			// The contract writes paths from api/openapi; a path beside the referring file is accepted too.
			file = path.Join(path.Dir(contractFile), "..", target)
			if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(file))); err != nil {
				file = path.Join(path.Dir(contractFile), target)
			}
		}
		d, ok := docs[file]
		if !ok {
			b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(file)))
			if err != nil || yaml.Unmarshal(b, &d) != nil {
				return nil, file
			}
			docs[file] = d
		}
		if pointer == "" {
			return d, file
		}
		return at(d, strings.Split(pointer, "/")...), file
	}
	seen := map[string]bool{}
	var walk func(v any, file, where string)
	walk = func(v any, file, where string) {
		switch x := v.(type) {
		case []any:
			for _, e := range x {
				walk(e, file, where)
			}
		case obj:
			if ref, ok := x["$ref"].(string); ok {
				t, in := resolve(file, ref)
				if t == nil {
					add("unresolved-ref", where, "the reference "+ref+" resolves to nothing, so what it carries was not judged")
				} else if k := in + "#" + ref[strings.Index(ref, "#")+1:]; !seen[k] {
					seen[k] = true
					walk(t, in, ref[strings.LastIndex(ref, "/")+1:])
				}
			}
			if props, ok := x["properties"].(obj); ok {
				for p := range props {
					n := strings.ToLower(strings.ReplaceAll(p, "_", ""))
					if n == "dn" || n == "distinguishedname" || strings.HasSuffix(p, "Dn") || strings.HasSuffix(p, "DN") || strings.HasSuffix(strings.ToLower(p), "_dn") {
						add("dn-property", where+"."+p, "an Explorer schema carries a DN property (EX3)")
					}
				}
			}
			for _, e := range x {
				walk(e, file, where)
			}
		}
	}
	paths, _ := doc["paths"].(obj)
	found := false
	for p, item := range paths {
		if !strings.HasPrefix(p, "/directory/explorer") {
			continue
		}
		found = true
		walk(item, contractFile, p)
		// Parameters of the path apply to each of its operations.
		ops, _ := item.(obj)
		params, _ := ops["parameters"].([]any)
		for _, op := range ops {
			more, _ := at(op, "parameters").([]any)
			params = append(params, more...)
		}
		for _, prm := range params {
			if ref, ok := at(prm, "$ref").(string); ok {
				prm, _ = resolve(contractFile, ref)
			}
			if at(prm, "in") == "path" && at(prm, "schema", "format") != "uuid" {
				add("path-identifier", p, "a path identifier is not format uuid (EX3)")
			}
		}
	}
	if !found {
		add("contract-missing", "paths", "no /directory/explorer operation in the contract")
	}
	return nil
}
