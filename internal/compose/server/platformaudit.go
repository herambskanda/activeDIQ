package server

import (
	"context"
	"crypto/rand"
	"fmt"
	"strconv"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/audit/chain"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/keys"
	"github.com/skenzeriq/activediq/internal/platform/store"
)

// installationAuditTimeout bounds one installation-key record, which runs detached from its caller.
const installationAuditTimeout = 10 * time.Second

// installationAuditor records installation-key events on the platform audit chain (keys.InstallationAuditor).
// Every record is its own platform transaction, so it survives the caller rolling back. That takes a second
// main-pool connection while the caller's transaction is open: the pool needs at least two.
type installationAuditor struct {
	db   *store.DB
	sink audit.PlatformSink
}

// RecordInstallationKey commits ev. It runs on after a cancelled caller, so the failure is still recorded.
func (a installationAuditor) RecordInstallationKey(ctx context.Context, ev keys.InstallationEvent) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), installationAuditTimeout)
	defer cancel()
	event := installationEvent(ev, "keys."+rand.Text(), time.Now())
	if err := a.db.WithPlatform(ctx, "server: record an installation-key event on the platform chain", func(ctx context.Context, tx store.Tx) error {
		return a.sink.AppendPlatform(ctx, tx, event)
	}); err != nil {
		return fmt.Errorf("server: record installation-key event: %w", err)
	}
	return nil
}

// installationEvent is the platform-chain form of ev: identifiers and codes only, never key material.
func installationEvent(ev keys.InstallationEvent, id string, at time.Time) audit.Event {
	outcome := audit.Success
	if ev.Outcome != keys.UnsealOK {
		outcome = audit.Failure
	}
	// Details are in strictly increasing key order; a success has no code.
	var details []chain.Detail
	if ev.Code != "" {
		details = append(details, chain.Detail{Key: "code", Value: ev.Code})
	}
	details = append(details, chain.Detail{Key: audit.InstallationReasonDetail, Value: ev.Reason},
		chain.Detail{Key: "version", Value: strconv.FormatUint(uint64(ev.Version), 10)})
	return audit.Event{ID: id, Kind: audit.Kind(ev.Action), At: at,
		Actor:     authority.Chain{Requester: authority.Principal{ID: "system:keys", Kind: authority.System}},
		Component: "keys", Outcome: outcome, Details: details}
}

// newPlatformCheckpointer composes the platform chain's signer over the installation key, whose every use
// is recorded on that same chain.
func newPlatformCheckpointer(db *store.DB, ch *audit.Chainer, kekp keys.Provider) (*audit.PlatformCheckpointer, error) {
	ik, err := keys.NewInstallationKeys(kekp, installationAuditor{db: db, sink: ch})
	if err != nil {
		return nil, fmt.Errorf("server: installation keys: %w", err)
	}
	return audit.NewPlatformCheckpointer(ch, ik), nil
}
