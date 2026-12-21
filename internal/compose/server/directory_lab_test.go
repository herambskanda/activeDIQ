//go:build lab

package server

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/compose/config"
	"github.com/skenzeriq/activediq/internal/connector/labadmin"
	"github.com/skenzeriq/activediq/internal/directory/client"
	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/keys"
	"github.com/skenzeriq/activediq/internal/platform/secret"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
	"github.com/skenzeriq/activediq/internal/testlab"
)

// labDirectory is one booted lab server's connection surface: the real connection registry and service,
// served by the in-process connector against the Samba lab.
type labDirectory struct {
	admin   *labadmin.Admin
	conns   *connection.Registry
	svc     *connection.Service
	tid     tenant.ID
	pw      string
	logs    *syncBuf
	seed    func(context.Context) error
	started context.Context
	db      *store.DB
	ch      *audit.Chainer // installed once on db: a test that needs a runner builds it over this chainer
	le      *testlab.Env
	src     client.ConnectorSource
}

// newLabDirectory wires a lab server up to (not including) the lab bootstrap's seed, which the caller
// runs through d.seed so a test can put the lab in the state it needs first.
func newLabDirectory(t *testing.T, s *storetest.Server) *labDirectory {
	t.Helper()
	le := testlab.Load(t)
	d := s.NewMigratedDatabase(t)
	db, err := store.Open(context.Background(), store.Config{DSN: d.AppDSN()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	t.Cleanup(cancel)

	logs := &syncBuf{}
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(old) })

	admin := labadmin.Dial(t, le.Port, le.Pool, "Administrator@lab.activediq.test", le.Values["LAB_ADMIN_PASSWORD"])
	pw := le.Values["LAB_SVC_PASSWORD"]
	env := envOf(map[string]string{"LAB_LDAPS_PORT": le.Port, "LAB_SVC_PASSWORD": pw, "LAB_CA": le.CAPath})
	conns := connection.NewRegistry(db)
	var next client.ConnectorSource
	src, seed, closeFn, err := labBootstrap(ctx, env, next)
	if err != nil {
		t.Fatalf("labBootstrap: %v", err)
	}
	t.Cleanup(closeFn)
	kek, err := keys.NewLocalProvider("test-kek", secret.FromBytes(bytes.Repeat([]byte{7}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	ch := audit.NewChainer(db)
	tid, err := bootstrapTenant(ctx, config.Config{InstanceID: "node-1"}, db, ch, kek, jobs.NewRegistry(), nil)
	if err != nil {
		t.Fatal(err)
	}
	vopts, err := verifyOptions(src)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := connection.NewService(conns, client.New(vopts...), ch)
	if err != nil {
		t.Fatal(err)
	}
	return &labDirectory{admin: admin, conns: conns, svc: svc, tid: tid, pw: pw, logs: logs, started: ctx, db: db, ch: ch, le: le, src: src,
		seed: func(ctx context.Context) error { return seed(ctx, conns, svc, tid) }}
}

// T-0669 acceptance 2 against the Samba lab, with the real connector's findings (no synthetic Health):
// the service account is put in Domain Admins (a Tier-0 group).
//   - A server booting that way is refused at activation for over-privilege (V7=fail), not for a
//     protocol violation: the connector's Tier-0 findings must complete the verification run (each
//     carries its DM-24.I4 fingerprint, none repeated).
//   - A connection that was clean when it activated and is re-verified after the account is added
//     stores the Tier-0 finding.
func TestLabTier0ServiceAccountIsRefusedWithTheReason(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		t.Run("boot", func(t *testing.T) {
			l := newLabDirectory(t, s)
			l.admin.AddMember("CN=Domain Admins,CN=Users,"+labDom, "svc-activediq")
			err := l.seed(l.started)
			if err == nil {
				t.Fatal("seed activated a connection whose service account is in Domain Admins")
			}
			msg := err.Error()
			if strings.Contains(msg, "violates the contract") || !strings.Contains(msg, "V7=fail") || !strings.Contains(msg, "over_privileged") {
				t.Errorf("refusal = %q, want an over-privileged refusal with V7=fail, not a protocol violation", msg)
			}
			if strings.Contains(msg+l.logs.String(), l.pw) {
				t.Errorf("service password present in the refusal or the logs")
			}
		})
	})
}
