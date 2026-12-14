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

// The installation-scope audit records of the fleet gateway: access to the installation data key and
// every server certificate. Neither belongs to a tenant, so both go on the platform chain (ADR-0009
// section 6), each in its own transaction so a failure record survives the caller's rollback.

// installationAuditTimeout bounds one record's write.
const installationAuditTimeout = 10 * time.Second

const (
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

// RecordInstallationKey records one access to the installation data key.
func (a installationAudit) RecordInstallationKey(ctx context.Context, ev keys.InstallationEvent) error {
	outcome := audit.Success
	if ev.Outcome != keys.UnsealOK {
		outcome = audit.Failure
	}
	return a.record(ctx, audit.Event{Kind: audit.Kind(ev.Action), At: time.Now(), Component: "keys", Outcome: outcome, Reason: ev.Code,
		Details: []chain.Detail{{Key: "consumer", Value: ev.Reason}, {Key: "version", Value: strconv.FormatUint(uint64(ev.Version), 10)}}})
}

// RecordServerCert records one issued server certificate; a failure here fails the issuance.
func (a installationAudit) RecordServerCert(ctx context.Context, ev fleetsql.ServerCertEvent) error {
	return a.record(ctx, audit.Event{Kind: audit.Kind(ev.Kind), At: ev.At, Component: "fleet", Outcome: audit.Success,
		Details: []chain.Detail{
			{Key: "ca_pin", Value: ev.CASPKIPin},
			{Key: "names", Value: strings.Join(ev.Names, ",")},
			{Key: "not_after", Value: ev.NotAfter.UTC().Format(time.RFC3339)},
			{Key: "serial", Value: ev.Serial},
		}})
}

func (a installationAudit) renewalFailed(ctx context.Context) error {
	return a.record(ctx, audit.Event{Kind: kindServerCertRenewalFailed, At: time.Now(), Component: "fleet",
		Outcome: audit.Failure, Reason: reasonServerCertRenewal})
}

func (a installationAudit) record(ctx context.Context, ev audit.Event) error {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return fmt.Errorf("server: audit event id: %w", err)
	}
	ev.ID = string(ev.Kind) + "." + hex.EncodeToString(id[:])
	ev.Actor = authority.Chain{Requester: authority.Principal{ID: "fleet-gateway", Kind: authority.System}}
	ev.Target = authority.TargetRef{Class: "installation", GUID: audit.PlatformScopeID}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), installationAuditTimeout)
	defer cancel()
	return a.db.WithPlatform(ctx, "fleet: record an installation-scope event on the platform audit chain",
		func(ctx context.Context, tx store.Tx) error { return a.sink.AppendPlatform(ctx, tx, ev) })
}
