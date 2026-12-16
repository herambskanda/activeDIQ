package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/audit/chain"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/fleet/fleetsql"
	"github.com/skenzeriq/activediq/internal/platform/keys"
	"github.com/skenzeriq/activediq/internal/platform/store"
)

// The installation-scope audit records: access to the installation data key (whoever opens it: boot, the
// platform checkpoint job and export, the fleet gateway) and every fleet server certificate. Neither belongs to a tenant, so both go on the platform chain (ADR-0009
// section 6), each in its own transaction so a failure record survives the caller's rollback.

// installationAuditTimeout bounds one record's write, which runs detached from its caller.
const installationAuditTimeout = 10 * time.Second

const (
	actorKeys         authority.PrincipalID = "system:keys"
	actorFleetGateway authority.PrincipalID = "fleet-gateway"

	kindServerCertRenewalFailed audit.Kind = "fleet.server_cert.renewal_failed"
	reasonServerCertRenewal                = "server_cert_renewal_failed"
)

type installationAudit struct {
	db   *store.DB
	sink audit.PlatformSink
}

var (
	_ keys.InstallationAuditor   = installationAudit{}
	_ fleetsql.ServerCertAuditor = installationAudit{}
)

// RecordInstallationKey commits one access to the installation data key. It is its own platform
// transaction, a second main-pool connection while the caller's is open: the pool needs at least two.
func (a installationAudit) RecordInstallationKey(ctx context.Context, ev keys.InstallationEvent) error {
	return a.record(ctx, actorKeys, keyEvent(ev))
}

// keyEvent is the platform-chain form of ev: identifiers and codes only, never key material.
func keyEvent(ev keys.InstallationEvent) audit.Event {
	outcome := audit.Success
	if ev.Outcome != keys.UnsealOK {
		outcome = audit.Failure
	}
	// Details are in strictly increasing key order.
	return audit.Event{Kind: audit.Kind(ev.Action), At: time.Now(), Component: "keys", Outcome: outcome, Reason: ev.Code,
		Details: []chain.Detail{{Key: audit.InstallationReasonDetail, Value: ev.Reason}, {Key: "version", Value: strconv.FormatUint(uint64(ev.Version), 10)}}}
}

// RecordServerCert records one issued server certificate; a failure here fails the issuance.
func (a installationAudit) RecordServerCert(ctx context.Context, ev fleetsql.ServerCertEvent) error {
	return a.record(ctx, actorFleetGateway, audit.Event{Kind: audit.Kind(ev.Kind), At: ev.At, Component: "fleet", Outcome: audit.Success,
		Details: []chain.Detail{
			{Key: "ca_pin", Value: ev.CASPKIPin},
			{Key: "names", Value: strings.Join(ev.Names, ",")},
			{Key: "not_after", Value: ev.NotAfter.UTC().Format(time.RFC3339)},
			{Key: "serial", Value: ev.Serial},
		}})
}

func (a installationAudit) renewalFailed(ctx context.Context) error {
	return a.record(ctx, actorFleetGateway, audit.Event{Kind: kindServerCertRenewalFailed, At: time.Now(), Component: "fleet",
		Outcome: audit.Failure, Reason: reasonServerCertRenewal})
}

func (a installationAudit) record(ctx context.Context, actor authority.PrincipalID, ev audit.Event) error {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return fmt.Errorf("server: audit event id: %w", err)
	}
	ev.ID = string(ev.Kind) + "." + hex.EncodeToString(id[:])
	ev.Actor = authority.Chain{Requester: authority.Principal{ID: actor, Kind: authority.System}}
	ev.Target = authority.TargetRef{Class: "installation", GUID: audit.PlatformScopeID}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), installationAuditTimeout)
	defer cancel()
	if err := a.db.WithPlatform(ctx, "server: record an installation-scope event on the platform audit chain",
		func(ctx context.Context, tx store.Tx) error { return a.sink.AppendPlatform(ctx, tx, ev) }); err != nil {
		return fmt.Errorf("server: record installation-scope event: %w", err)
	}
	return nil
}
