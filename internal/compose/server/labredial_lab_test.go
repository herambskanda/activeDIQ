//go:build lab

package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/compose/config"
	"github.com/skenzeriq/activediq/internal/connector/labadmin"
	"github.com/skenzeriq/activediq/internal/connector/provider"
	"github.com/skenzeriq/activediq/internal/connector/service"
	"github.com/skenzeriq/activediq/internal/directory/attr/guid"
	"github.com/skenzeriq/activediq/internal/directory/client"
	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/keys"
	"github.com/skenzeriq/activediq/internal/platform/secret"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
	"github.com/skenzeriq/activediq/internal/testlab"
)

// destructiveEnv opts in to the tests that stop and start the lab DC. A plain `go test -tags lab`
// never restarts the DC under other tests; `make lab-test-redial` sets it.
const destructiveEnv = "ADIQ_LAB_DESTRUCTIVE"

// dockerDC stops or starts the lab DC container; the test fails, never skips, if docker cannot.
func dockerDC(t *testing.T, verb, container string) {
	t.Helper()
	if out, err := exec.Command("docker", verb, container).CombinedOutput(); err != nil {
		t.Fatalf("docker %s %s: %v: %s", verb, container, err, out)
	}
}

// waitDCHealthy waits until the container's own health check passes and LDAPS answers a verified
// handshake on the published port.
func waitDCHealthy(t *testing.T, le *testlab.Env, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	for {
		out, err := exec.Command("docker", "inspect", "-f", "{{.State.Health.Status}}", le.Container).Output()
		if err == nil && strings.TrimSpace(string(out)) == "healthy" {
			d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 2 * time.Second},
				Config: &tls.Config{RootCAs: le.Pool, ServerName: "localhost", MinVersion: tls.VersionTLS12}}
			if c, derr := d.Dial("tcp", "localhost:"+le.Port); derr == nil {
				_ = c.Close()
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("lab DC not healthy within %s", within)
		}
		time.Sleep(time.Second)
	}
}

// M1-F3 AC1 (was T-0847): a lab-build server keeps serving its in-process connector after the lab DC
// restarts, with no server restart.
func TestLabConnectorRecoversAfterDCRestart(t *testing.T) {
	if os.Getenv("ADIQ_LAB_DESTRUCTIVE") != "1" {
		t.Skip("restarts the lab DC: run `make lab-test-redial` (" + destructiveEnv + "=1)")
	}
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		le := testlab.Load(t)
		d := s.NewMigratedDatabase(t)
		db, err := store.Open(context.Background(), store.Config{DSN: d.AppDSN()})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(db.Close)
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
		defer cancel()

		var logs syncBuf
		old := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
		t.Cleanup(func() { slog.SetDefault(old) })

		pw := le.Values["LAB_SVC_PASSWORD"]
		env := envOf(map[string]string{"LAB_LDAPS_PORT": le.Port, "LAB_SVC_PASSWORD": pw, "LAB_CA": le.CAPath})
		conns := connection.NewRegistry(db)
		specs, err := labSpecs(env)
		if err != nil || len(specs) != 1 {
			t.Fatalf("lab specs = %d, %v", len(specs), err)
		}
		// What labBootstrap does for one lab, holding on to the build so the write gate can be read.
		build, err := newLabBuild(specs[0])
		if err != nil {
			t.Fatal(err)
		}
		cl, stop, err := build.inProcess(ctx)
		if err != nil {
			t.Fatalf("open lab connector: %v", err)
		}
		t.Cleanup(stop)
		src := client.NewLabSource(nil)
		kek, err := keys.NewLocalProvider("test-kek", secret.FromBytes(bytes.Repeat([]byte{7}, 32)))
		if err != nil {
			t.Fatal(err)
		}
		ch := audit.NewChainer(db)
		tid, err := bootstrapTenant(ctx, config.Config{InstanceID: "node-1"}, db, ch, kek, jobs.NewRegistry())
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
		cid, err := ensureActive(ctx, conns, svc, src, tid, labDisplayName(specs[0]), cl)
		if err != nil {
			t.Fatalf("seed: %v", err)
		}
		id := connection.ID(cid)
		actor := authority.Chain{Requester: authority.Principal{ID: "lab-test", Kind: authority.System}}
		vctx := authority.WithTenant(ctx, tid.String())
		verify := func() (connection.Verdict, error) {
			out, err := svc.Verify(vctx, tid, id, connection.KindManual, actor)
			return out.Verification.Verdict, err
		}
		if v, err := verify(); err != nil || v != connection.VerdictPass {
			t.Fatalf("control: verification before the restart = %q, %v", v, err)
		}

		gate := build.gate.Check(string(id), true, nil)
		if !gate.Open || len(gate.VerificationID) == 0 {
			t.Fatalf("control: write gate after a passed verification = %+v", gate)
		}
		root, err := guid.FromBytes(labadmin.Dial(t, le.Port, le.Pool, "Administrator@lab.activediq.test", le.Values["LAB_ADMIN_PASSWORD"]).ObjectGUID(labDom))
		if err != nil {
			t.Fatal(err)
		}
		describe := &connectorv1.DescribeRequest{Connection: &connectorv1.ConnectionRef{ConnectionId: cid,
			DirectoryIdentity: &connectorv1.DirectoryIdentity{Identity: &connectorv1.DirectoryIdentity_AdForest{
				AdForest: &connectorv1.AdForestIdentity{ForestRootNcGuid: provider.GUIDToWire(root)}}}}}

		// Whatever happens, leave the lab's DC running for what comes after.
		t.Cleanup(func() { dockerDC(t, "start", le.Container); waitDCHealthy(t, le, 3*time.Minute) })
		dockerDC(t, "stop", le.Container)
		if v, err := verify(); err == nil && v == connection.VerdictPass {
			t.Fatalf("verification passed with the DC stopped")
		} else {
			t.Logf("DC stopped: verdict %q, err %v", v, err)
		}

		dockerDC(t, "start", le.Container)
		waitDCHealthy(t, le, 3*time.Minute)
		start := time.Now()
		// A read re-dials, and the re-dial keeps the write gate: no new verification happened.
		for {
			cc, err := src.Connector(ctx, cid)
			if err != nil {
				t.Fatal(err)
			}
			_, err = cc.Describe(ctx, describe)
			if err == nil {
				break
			}
			if time.Since(start) > 30*time.Second {
				t.Fatalf("Describe still fails 30 s after the DC came back: %v", err)
			}
			time.Sleep(time.Second)
		}
		if after := build.gate.Check(string(id), true, nil); !reflect.DeepEqual(after, gate) {
			t.Errorf("write gate after the re-dial = %+v, want it unchanged: %+v", after, gate)
		}
		for {
			v, err := verify()
			if err == nil && v == connection.VerdictPass {
				t.Logf("recovered %s after the DC was healthy", time.Since(start).Round(100*time.Millisecond))
				break
			}
			if time.Since(start) > 30*time.Second {
				t.Fatalf("30 s after the DC came back: verdict %q, err %v", v, err)
			}
			time.Sleep(time.Second)
		}
		// The new session's verify handler records into the same book the process started with.
		if last := build.gate.Check(string(id), true, nil); !last.Open || bytes.Equal(last.VerificationID, gate.VerificationID) {
			t.Errorf("write gate after the verification on the new session = %+v, want it open with a new verification", last)
		}
		if pw == "" || strings.Contains(logs.String(), pw) {
			t.Error("service password empty or present in the logs")
		}
	})
}

// A password the DC refuses is reported as such by the opener, which is what gives the Redialer its long
// wait. One bad bind; the lab has no lockout threshold this could reach.
func TestLabOpenReportsARefusedPassword(t *testing.T) {
	le := testlab.Load(t)
	specs, err := labSpecs(envOf(map[string]string{"LAB_LDAPS_PORT": le.Port, "LAB_SVC_PASSWORD": "not-the-password", "LAB_CA": le.CAPath}))
	if err != nil || len(specs) != 1 {
		t.Fatalf("lab specs = %d, %v", len(specs), err)
	}
	build, err := newLabBuild(specs[0])
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if _, err := build.open(ctx); !errors.Is(err, service.ErrCredentialRefused) {
		t.Fatalf("open with a wrong password = %v, want service.ErrCredentialRefused", err)
	}
}
