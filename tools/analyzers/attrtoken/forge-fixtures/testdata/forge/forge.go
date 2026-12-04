// Package forge must not compile: AllowedAttr cannot be constructed outside package write.
package forge

import "github.com/skenzeriq/activediq/internal/connector/write"

var Forged = write.AllowedAttr{name: "member"}
