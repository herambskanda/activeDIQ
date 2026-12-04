// Package directory is the server module of read-only directory queries: universal search over the
// inventory (searchDirectory, ADR-0011) and the Explorer reads. Nothing here builds a directory query from
// client text. Results are trimmed to the principal's authz.ReadScope for directory.read by the search
// service, the one scope renderer; without a ReadScopes producer nothing is answered.
package directory

import "github.com/skenzeriq/activediq/internal/platform/authz"

// ReadPermission is what directory search and the Explorer need; it is not a step-up permission.
const ReadPermission authz.Permission = "directory.read"
