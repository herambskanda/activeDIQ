package server

import (
	"fmt"

	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/keys"
	"github.com/skenzeriq/activediq/internal/platform/store"
)

// newPlatformCheckpointer composes the platform chain's signer over the installation key, whose every use
// is recorded on that same chain.
func newPlatformCheckpointer(db *store.DB, ch *audit.Chainer, kekp keys.Provider) (*audit.PlatformCheckpointer, error) {
	ik, err := keys.NewInstallationKeys(kekp, installationAudit{db: db, sink: ch})
	if err != nil {
		return nil, fmt.Errorf("server: installation keys: %w", err)
	}
	return audit.NewPlatformCheckpointer(ch, ik), nil
}
