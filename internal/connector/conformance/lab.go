package conformance

import (
	"crypto/tls"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/go-ldap/ldap/v3"

	"github.com/skenzeriq/activediq/internal/connector/ad/adtest"
	"github.com/skenzeriq/activediq/internal/connector/provider"
	"github.com/skenzeriq/activediq/internal/directory/attr/guid"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
	"github.com/skenzeriq/activediq/internal/testlab"
)

// The lab's fixed names (ad-lab runbook §2). The service account is created per run and removed with it.
const (
	LabDomainDN = "DC=lab,DC=activediq,DC=test"
	labRealm    = "LAB.ACTIVEDIQ.TEST"
	labHost     = "dc1.lab.activediq.test"
	labAccount  = "svc-p3-conf"
	labConnID   = "p3-conformance"
)

// Lab is the running Samba lab as the cases see it: the connector's service identity, and the
// administrator's independent direct LDAP view that every expectation is checked against.
type Lab struct {
	Env   *testlab.Env
	Admin *ldap.Conn
	// ForestGUID is the objectGUID of the forest root head, read directly.
	ForestGUID guid.GUID

	keytab  string // keytab file, written once
	workDir string
	n       int
	mu      sync.Mutex
}

// LoadLab returns the lab, or fails tb with the `make lab-up` instruction: a conformance run never
// skips for a missing lab.
func LoadLab(tb testing.TB) *Lab {
	tb.Helper()
	env := testlab.Load(tb)
	admin, err := ldap.DialURL("ldaps://localhost:"+env.Port, ldap.DialWithTLSConfig(&tls.Config{RootCAs: env.Pool, ServerName: "localhost"}))
	if err != nil {
		tb.Fatalf("lab admin connection: %v", err)
	}
	tb.Cleanup(func() { _ = admin.Close() })
	if err := admin.Bind("Administrator@lab.activediq.test", env.Values["LAB_ADMIN_PASSWORD"]); err != nil {
		tb.Fatalf("lab admin bind: %v", err)
	}
	l := &Lab{Env: env, Admin: admin, workDir: tb.TempDir()}
	g, err := guid.FromBytes(l.Read(tb, LabDomainDN, "objectGUID").GetRawAttributeValue("objectGUID"))
	if err != nil {
		tb.Fatalf("forest root objectGUID: %v", err)
	}
	l.ForestGUID = g
	l.keytab = adtest.LabServiceKeytab(tb, env.Container, labAccount, labRealm, LabDomainDN, l.workDir)
	return l
}

// Read is a direct base-object read by the lab administrator.
func (l *Lab) Read(tb testing.TB, dn string, attrs ...string) *ldap.Entry {
	tb.Helper()
	r, err := l.Admin.Search(ldap.NewSearchRequest(dn, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", attrs, nil))
	if err != nil || len(r.Entries) != 1 {
		tb.Fatalf("direct read of %q: %v", dn, err)
	}
	return r.Entries[0]
}

// Identity is the directory identity the lab's forest root has.
func (l *Lab) Identity() *connectorv1.DirectoryIdentity {
	return &connectorv1.DirectoryIdentity{Identity: &connectorv1.DirectoryIdentity_AdForest{AdForest: &connectorv1.AdForestIdentity{
		ForestRootNcGuid: provider.GUIDToWire(l.ForestGUID)}}}
}

// ConnRef is the connection every case addresses.
func (l *Lab) ConnRef() *connectorv1.ConnectionRef {
	return &connectorv1.ConnectionRef{ConnectionId: labConnID, DirectoryIdentity: l.Identity()}
}

// Servers is the lab DC's LDAPS address.
func (l *Lab) Servers() []string { return []string{"localhost:" + l.Env.Port} }

// Endpoint is a fresh connector endpoint over servers: its own work directory, the shared keytab.
func (l *Lab) Endpoint(tb testing.TB, servers []string) Endpoint {
	tb.Helper()
	l.mu.Lock()
	l.n++
	dir := filepath.Join(l.workDir, fmt.Sprintf("ep%d", l.n))
	l.mu.Unlock()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		tb.Fatal(err)
	}
	return Endpoint{ConnectionID: labConnID, Servers: servers, ServerName: labHost, CAFile: l.Env.CAPath,
		Principal: labAccount, Realm: labRealm, KeytabFile: l.keytab,
		KDCs: []string{"localhost:" + l.Env.Values["LAB_KRB_PORT"]}, WorkDir: dir}
}

// Proxy is a TCP relay in front of the lab DC that a case can cut: the listener closes and every
// relayed connection drops, so the DC is genuinely unreachable at that address (a closed port).
type Proxy struct {
	ln    net.Listener
	mu    sync.Mutex
	conns []net.Conn
	bytes int64 // atomic; a function, not a method, so the write-guard scan sees no .Add
}

// NewProxy relays 127.0.0.1:<new port> to the lab DC's LDAPS port.
func (l *Lab) NewProxy(tb testing.TB) *Proxy {
	tb.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		tb.Fatal(err)
	}
	p := &Proxy{ln: ln}
	target := "127.0.0.1:" + l.Env.Port
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			u, err := net.Dial("tcp", target)
			if err != nil {
				_ = c.Close()
				continue
			}
			p.mu.Lock()
			p.conns = append(p.conns, c, u)
			p.mu.Unlock()
			go p.pipe(c, u)
			go p.pipe(u, c)
		}
	}()
	tb.Cleanup(p.Cut)
	return p
}

func (p *Proxy) pipe(dst, src net.Conn) {
	buf := make([]byte, 32<<10)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			atomic.AddInt64(&p.bytes, int64(n))
			if _, werr := dst.Write(buf[:n]); werr != nil {
				break
			}
		}
		if err != nil {
			break
		}
	}
	_ = dst.Close()
	_ = src.Close()
}

// Bytes is how much has crossed the proxy in both directions: a quiet proxy means the connector
// issued no request to the DC.
func (p *Proxy) Bytes() int64 { return atomic.LoadInt64(&p.bytes) }

// Addr is the proxy's host:port.
func (p *Proxy) Addr() string { return p.ln.Addr().String() }

// Cut closes the listener and drops every relayed connection. It is idempotent.
func (p *Proxy) Cut() {
	_ = p.ln.Close()
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range p.conns {
		_ = c.Close()
	}
	p.conns = nil
}
