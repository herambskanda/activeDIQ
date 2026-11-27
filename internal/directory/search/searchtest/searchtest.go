// Package searchtest holds test doubles for the search module's ports.
package searchtest

import (
	"context"

	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// CursorKey is a fixed cursor key for every tenant: two Services built from the same CursorKey model two
// nodes on one custody key.
type CursorKey []byte

// CursorKey returns a copy of the key.
func (k CursorKey) CursorKey(context.Context, tenant.ID) ([]byte, error) {
	return append([]byte(nil), k...), nil
}

// New returns a 32-byte key made of fill, so different fills are different keys.
func New(fill byte) CursorKey {
	k := make(CursorKey, 32)
	for i := range k {
		k[i] = fill
	}
	return k
}
