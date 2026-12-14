package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/netutil"
	"google.golang.org/grpc"
	"google.golang.org/grpc/keepalive"

	"github.com/skenzeriq/activediq/internal/compose/config"
	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/fleet/fleetsql"
	"github.com/skenzeriq/activediq/internal/platform/fleet/gateway"
	"github.com/skenzeriq/activediq/internal/platform/keys"
	"github.com/skenzeriq/activediq/internal/platform/store"
	fleetv1 "github.com/skenzeriq/activediq/internal/proto/activediq/fleet/v1"
)

// The fleet listener (ADR-0008, T-0717): the one port components dial. Enroll is server-TLS only, with
// the enrolment token as the credential; Tunnel needs a client certificate of the tenant its SAN names.
// It is off unless configured, and a configuration it cannot serve stops startup.

const (
	// fleetRenewRetry is the wait after a failed certificate renewal; the old certificate keeps serving.
	fleetRenewRetry = time.Hour
	// fleetHandshakeTimeout and fleetMaxStreams bound what an unauthenticated peer can hold open.
	fleetHandshakeTimeout = 10 * time.Second
	fleetMaxStreams       = 32
	fleetMaxConns         = 256 // far above one installation's connector count
	// fleetMaxIdle closes a connection with no open call; an attached tunnel is an open call.
	fleetMaxIdle = 5 * time.Minute
)

type fleetListenerDeps struct {
	DB       *store.DB
	Chainer  *audit.Chainer
	KEK      keys.Provider
	Enroller *fleetsql.Enroller
	Tunnel   TunnelDeps
	Alerts   fleetsql.Alerter
	Logger   *slog.Logger
}

// fleetListener is a running listener. A nil one is "off": every method is safe on it.
type fleetListener struct {
	srv    *grpc.Server
	addr   string
	pin    string
	cert   atomic.Pointer[tls.Certificate]
	cancel context.CancelFunc
	wg     sync.WaitGroup
	served chan error
}

// startFleet starts the listener when cfg configures one and returns nil, nil when it does not. Nothing
// of the fleet's installation state (server CA, installation key, platform chain) is touched when off.
func startFleet(ctx context.Context, cfg config.Config, d fleetListenerDeps) (*fleetListener, error) {
	if cfg.FleetAddr == "" {
		return nil, nil
	}
	if d.DB == nil || d.Chainer == nil || d.KEK == nil || d.Enroller == nil || d.Alerts == nil || len(cfg.FleetEndpoints) == 0 {
		return nil, errors.New("server: fleet listener needs the store, the audit chain, the key provider, the enroller, the alerter and endpoints")
	}
	log := d.Logger
	if log == nil {
		log = slog.Default()
	}
	rec := installationAudit{db: d.DB, sink: d.Chainer}
	ik, err := keys.NewInstallationKeys(d.KEK, rec)
	if err != nil {
		return nil, fmt.Errorf("server: fleet installation keys: %w", err)
	}
	if err := initPlatformChain(ctx, d.DB, audit.NewPlatformCheckpointer(d.Chainer, ik)); err != nil {
		return nil, err
	}
	names := make([]string, 0, len(cfg.FleetEndpoints))
	d.Enroller.Endpoints = nil
	for _, e := range cfg.FleetEndpoints {
		names = append(names, e.Host)
		d.Enroller.Endpoints = append(d.Enroller.Endpoints, fleetsql.Endpoint{Host: e.Host, Port: e.Port})
	}
	d.Enroller.InstallationKeys, d.Enroller.ServerAudit = ik, rec

	first, err := d.Enroller.SignServerLeaf(ctx, names)
	if err != nil {
		return nil, fmt.Errorf("server: fleet server certificate: %w", err)
	}
	anchors := &fleetsql.TrustAnchors{DB: d.DB, Alerts: d.Alerts}
	pool, err := gateway.NewPoolProvider(gateway.PoolConfig{Load: anchors.Certificates, Logger: log})
	if err != nil {
		return nil, fmt.Errorf("server: fleet client CA pool: %w", err)
	}
	if err := pool.Refresh(ctx); err != nil {
		return nil, fmt.Errorf("server: fleet client CA pool: %w", err)
	}
	gw, err := gateway.NewGateway(gateway.Config{
		Methods: map[string]gateway.AuthClass{
			gateway.EnrollMethod:                gateway.ClassPublic,
			fleetv1.Fleet_Tunnel_FullMethodName: gateway.ClassClientCert,
		},
		CAs:        d.Enroller,
		Components: &fleetsql.Lifecycle{DB: d.DB},
		Superseded: &fleetsql.SupersededReporter{DB: d.DB, Audit: d.Chainer, Alerts: d.Alerts},
		Logger:     log,
	})
	if err != nil {
		return nil, fmt.Errorf("server: fleet gateway: %w", err)
	}
	svc, err := NewFleetService(d.Enroller, d.Tunnel)
	if err != nil {
		return nil, err
	}
	l := &fleetListener{served: make(chan error, 1)}
	l.cert.Store(&first)
	l.srv, err = gw.NewRenewingServer(l.cert.Load, pool.Pool,
		func(r grpc.ServiceRegistrar) {
			// A new tenant's first enrolment makes its CA; refresh the pool so its tunnel is not refused
			// until the next interval.
			fleetv1.RegisterFleetServer(r, refreshOnEnroll{svc, pool.Invalidate})
		},
		grpc.ConnectionTimeout(fleetHandshakeTimeout), grpc.MaxConcurrentStreams(fleetMaxStreams),
		grpc.KeepaliveParams(keepalive.ServerParameters{MaxConnectionIdle: fleetMaxIdle}))
	if err != nil {
		return nil, fmt.Errorf("server: fleet listener: %w", err)
	}
	err = d.DB.WithPlatform(ctx, "fleet: read the server CA pin for the start-up log", func(ctx context.Context, tx store.Tx) error {
		l.pin, err = d.Enroller.ServerPin(ctx, tx)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("server: fleet server pin: %w", err)
	}
	ln, err := net.Listen("tcp", cfg.FleetAddr)
	if err != nil {
		return nil, fmt.Errorf("server: fleet listen: %w", err)
	}
	l.addr = ln.Addr().String()
	rctx, cancel := context.WithCancel(ctx)
	l.cancel = cancel
	l.wg.Add(2)
	go func() { defer l.wg.Done(); pool.Run(rctx) }()
	go func() {
		defer l.wg.Done()
		renewServerCert(rctx, &l.cert, func(ctx context.Context) (tls.Certificate, error) {
			return d.Enroller.SignServerLeaf(ctx, names)
		}, func(ctx context.Context, err error) {
			log.Error("server: fleet server certificate renewal failed; the current one keeps serving until it expires",
				"error", err, "not_after", l.cert.Load().Leaf.NotAfter)
			if aerr := rec.renewalFailed(ctx); aerr != nil {
				log.Error("server: fleet renewal failure could not be recorded", "error", aerr)
			}
		})
	}()
	// The port is open to unauthenticated peers (Enroll): cap connections so they cannot exhaust the server.
	go func() { l.served <- l.srv.Serve(netutil.LimitListener(ln, fleetMaxConns)) }()
	// The pin is public (ADR-0008 item 3): operators give it to a component with its token.
	log.Info("server: fleet listening (TLS)", "addr", l.addr, "server_pin", l.pin)
	return l, nil
}

// initPlatformChain commits the platform chain's head, then its checkpoint key. Two transactions: the
// installation key source records on the chain in its own transaction and must see the head.
func initPlatformChain(ctx context.Context, db *store.DB, cp *audit.PlatformCheckpointer) error {
	if err := db.WithPlatform(ctx, "fleet: create the platform audit chain head", cp.InitHead); err != nil {
		return fmt.Errorf("server: platform audit chain: %w", err)
	}
	if err := db.WithPlatform(ctx, "fleet: initialise the platform audit chain", cp.InitPlatform); err != nil {
		return fmt.Errorf("server: platform audit chain: %w", err)
	}
	return nil
}

// renewAt is two thirds of the way through the certificate's life (ADR-0008 item 6).
func renewAt(c *tls.Certificate) time.Time {
	return c.Leaf.NotBefore.Add(c.Leaf.NotAfter.Sub(c.Leaf.NotBefore) * 2 / 3)
}

// renewServerCert replaces the served certificate when it passes renewAt, until ctx ends. A failure
// keeps the current one and is retried.
func renewServerCert(ctx context.Context, cur *atomic.Pointer[tls.Certificate], sign func(context.Context) (tls.Certificate, error), failed func(context.Context, error)) {
	wait := time.Until(renewAt(cur.Load()))
	for {
		t := time.NewTimer(max(wait, 0))
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		c, err := sign(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			failed(ctx, err)
			wait = fleetRenewRetry
			continue
		}
		cur.Store(&c)
		// A certificate clamped to a CA near its end can be past renewAt at once: never spin.
		wait = max(time.Until(renewAt(&c)), fleetRenewRetry)
	}
}

// err is the channel the serve loop reports on; a nil listener never reports.
func (l *fleetListener) err() <-chan error {
	if l == nil {
		return nil
	}
	return l.served
}

// close stops the listener at once: tunnels are long-lived and components redial.
func (l *fleetListener) close() {
	if l == nil {
		return
	}
	l.cancel()
	l.srv.Stop()
	l.wg.Wait()
}

// refreshOnEnroll asks for a client-CA pool refresh after an enrolment that succeeded.
type refreshOnEnroll struct {
	fleetv1.FleetServer
	refresh func()
}

func (s refreshOnEnroll) Enroll(ctx context.Context, req *fleetv1.EnrollRequest) (*fleetv1.EnrollResponse, error) {
	resp, err := s.FleetServer.Enroll(ctx, req)
	if err == nil {
		s.refresh()
	}
	return resp, err
}
