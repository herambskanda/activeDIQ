package server

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/compose/config"
	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/egress"
	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/keys"
	"github.com/skenzeriq/activediq/internal/platform/notify/syslog"
	"github.com/skenzeriq/activediq/internal/platform/secret"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

// The wiring as Run makes it: a created destination is forwarded to by the worker's audit.forward job,
// and its cursor moves.
func TestAuditForwardReachesTheDestination(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		d := s.NewMigratedDatabase(t)
		db, err := store.Open(ctx, store.Config{DSN: d.AppDSN()})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(db.Close)
		kek, err := keys.NewLocalProvider("test-kek", secret.FromBytes(bytes.Repeat([]byte{7}, 32)))
		if err != nil {
			t.Fatal(err)
		}

		ln, err := net.Listen("tcp", "127.0.0.1:0")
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

		eg, err := egress.New(egress.Config{Allow: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}})
		if err != nil {
			t.Fatal(err)
		}
		fw, err := syslog.NewForwarder(db, eg)
		if err != nil {
			t.Fatal(err)
		}
		forward := &siemForward{sinks: fw.Resolve}
		ch := audit.NewChainer(db)
		siem, err := syslog.NewStore(db, ch, forward.schedule)
		if err != nil {
			t.Fatal(err)
		}
		jreg := jobs.NewRegistry()
		tid, err := bootstrapTenant(ctx, config.Config{InstanceID: "node-1"}, db, ch, kek, jreg, forward)
		if err != nil {
			t.Fatal(err)
		}
		by := authority.Chain{Requester: authority.Principal{ID: "u1", Kind: authority.Human}}
		v, err := siem.Create(ctx, tid, syslog.Spec{Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port,
			Transport: syslog.TCP, PlaintextOptIn: true}, by, "r1")
		if err != nil {
			t.Fatal(err)
		}

		done := make(chan error, 1)
		go func() { done <- runWorker(ctx, db, jreg, jobs.WorkerConfig{Holder: "node-1"}) }()
		defer func() { cancel(); <-done }()

		for found := false; !found; {
			select {
			case f := <-frames:
				found = strings.Contains(f, `"kind":"siem.destination.created"`)
			case <-time.After(time.Minute):
				t.Fatal("the destination's creation never reached the listener")
			}
		}
		var cursor int
		for end := time.Now().Add(30 * time.Second); cursor == 0; time.Sleep(100 * time.Millisecond) {
			if err := db.WithTenant(ctx, tid, func(ctx context.Context, tx store.Tx) error {
				st, err := audit.GetForwardStatus(ctx, tx, tid, syslog.SinkID(v.ID))
				cursor = int(st.EventSeq)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			if time.Now().After(end) {
				t.Fatal("the cursor did not advance")
			}
		}
	})
}
