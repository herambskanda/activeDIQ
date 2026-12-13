package main

import (
	"errors"
	"io/fs"
	"os"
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
	seen := map[string]bool{}
	var walk func(v any, where string)
	walk = func(v any, where string) {
		switch x := v.(type) {
		case []any:
			for _, e := range x {
				walk(e, where)
			}
		case obj:
			if ref, ok := x["$ref"].(string); ok {
				if _, name, ok := strings.Cut(ref, "#/components/schemas/"); ok && !seen[name] {
					seen[name] = true
					walk(at(doc, "components", "schemas", name), name)
				}
			}
			if props, ok := x["properties"].(obj); ok {
				for p := range props {
					if n := strings.ToLower(strings.ReplaceAll(p, "_", "")); n == "dn" || n == "distinguishedname" || strings.HasSuffix(p, "Dn") || strings.HasSuffix(p, "DN") {
						add("dn-property", where+"."+p, "an Explorer schema carries a DN property (EX3)")
					}
				}
			}
			for _, e := range x {
				walk(e, where)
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
		walk(item, p)
		params, _ := at(item, "get", "parameters").([]any)
		for _, prm := range params {
			if ref, ok := at(prm, "$ref").(string); ok {
				_, name, _ := strings.Cut(ref, "#/components/parameters/")
				prm = at(doc, "components", "parameters", name)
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
