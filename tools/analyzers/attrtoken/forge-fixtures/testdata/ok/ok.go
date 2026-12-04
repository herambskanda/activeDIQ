// Package ok compiles: the only way to a non-zero AllowedAttr is CheckAttribute.
package ok

import "github.com/skenzeriq/activediq/internal/connector/write"

func Use(s write.AttrSchema) (string, error) {
	a, err := write.CheckAttribute("description", s)
	return a.Name(), err
}
