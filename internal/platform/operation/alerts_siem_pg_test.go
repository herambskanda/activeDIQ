package operation

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/egress"
	"github.com/skenzeriq/activediq/internal/platform/notify/syslog"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// siemListener is a TLS syslog receiver on loopback that yields every octet-counted frame.
func siemListener(t *testing.T) (int, *x509.CertPool, <-chan string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "siem"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(c)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	frames := make(chan string, 1000)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			r := bufio.NewReader(conn)
			for {
				count, err := r.ReadString(' ')
				if err != nil {
					break
				}
				n, err := strconv.Atoi(strings.TrimSuffix(count, " "))
				if err != nil || n < 0 || n > 1<<20 {
					break
				}
				b := make([]byte, n)
				if _, err := io.ReadFull(r, b); err != nil {
					break
				}
				frames <- string(b)
			}
			conn.Close()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, pool, frames
}

// Plan §6 test 7: the Tier-0 event of each of the three paths reaches the SIEM with its objects, at
// syslog severity critical.
func TestTier0EventReachesSIEM(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()
		for _, path := range tier0Paths {
			p := newPRig(t, s, rigOpt{})
			const object = "22222222-2222-4222-8222-222222222222"
			p.tier0Path(path, rowWriter{}, step.Tier0Finding{Object: object, Bases: []string{"C2"}})

			port, pool, frames := siemListener(t)
			eg, err := egress.New(egress.Config{Allow: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, RootCAs: pool})
			if err != nil {
				t.Fatal(err)
			}
			var sinkID string
			dest, err := syslog.NewStore(p.db, p.r.cfg.Audit.(*audit.Chainer), func(_ context.Context, _ store.Tx, _ tenant.ID, id string) error {
				sinkID = id
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := dest.Create(ctx, p.tn, syslog.Spec{Host: "127.0.0.1", Port: port}, alice, "siem-"+path); err != nil {
				t.Fatal(err)
			}
			fw, err := syslog.NewForwarder(p.db, eg)
			if err != nil {
				t.Fatal(err)
			}
			sink, ok := fw.Resolve(p.tn, sinkID)
			if !ok {
				t.Fatal("no sink for the destination")
			}
			var batch []audit.Record
			if err := p.db.WithTenant(ctx, p.tn, func(ctx context.Context, tx store.Tx) error {
				rows, err := tx.Query(ctx, `SELECT seq, envelope FROM audit_event WHERE tenant_id = $1::uuid ORDER BY seq`, p.tn.String())
				if err != nil {
					return err
				}
				defer rows.Close()
				for rows.Next() {
					r := audit.Record{Kind: audit.RecordEvent}
					if err := rows.Scan(&r.Event.Seq, &r.Event.Envelope); err != nil {
						return err
					}
					r.Seq = r.Event.Seq
					batch = append(batch, r)
				}
				return rows.Err()
			}); err != nil {
				t.Fatal(err)
			}
			if err := sink.Deliver(ctx, p.tn, batch); err != nil {
				t.Fatalf("%s: %v", path, err)
			}
			found := false
			for range batch {
				select {
				case f := <-frames:
					// <106> is facility 13 (log audit), severity 2 (critical).
					if strings.HasPrefix(f, "<106>1 ") && strings.Contains(f, object) && strings.Contains(f, `"alert_reason":"tier0_after_write"`) {
						found = true
					}
				case <-time.After(5 * time.Second):
					t.Fatalf("%s: frames missing", path)
				}
			}
			if !found {
				t.Fatalf("%s: the Tier-0 event did not reach the SIEM", path)
			}
		}
	})
}
