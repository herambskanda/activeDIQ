// Package fleettest holds test-only PKI for fleet proofs: a throwaway certificate authority that
// signs installation server certificates and component client certificates carrying the fleet
// identity URIs. Keys are generated per call and never leave the test process. Import it from
// _test.go files only.
package fleettest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"

	"github.com/skenzeriq/activediq/internal/platform/fleet"
	"github.com/skenzeriq/activediq/internal/platform/fleet/gateway"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// Authority is a test CA: an installation server CA or a tenant client CA.
type Authority struct {
	Cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

// NewAuthority returns a fresh self-signed CA named cn, valid for a day.
func NewAuthority(t testing.TB, cn string) Authority {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true, MaxPathLen: 0, MaxPathLenZero: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return Authority{c, k}
}

// Sign signs tpl for pub with a and returns the DER. A zero NotBefore gets a one-hour validity
// window around now.
func (a Authority) Sign(t testing.TB, tpl *x509.Certificate, pub any) []byte {
	t.Helper()
	tpl.SerialNumber = big.NewInt(time.Now().UnixNano())
	if tpl.NotBefore.IsZero() {
		tpl.NotBefore, tpl.NotAfter = time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, a.Cert, pub, a.key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// ServerCert is a TLS server certificate for localhost signed by a, with the CA appended to the
// chain as an installation server presents it.
func (a Authority) ServerCert(t testing.TB) tls.Certificate {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der := a.Sign(t, &x509.Certificate{
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature,
	}, k.Public())
	return tls.Certificate{Certificate: [][]byte{der, a.Cert.Raw}, PrivateKey: k}
}

// ClientCert is a connector component certificate for (tid, comp) signed by a. It is loaded the way
// a component loads its persisted leaf (dial.State: tls.X509KeyPair over the PEM leaf and key), so
// the component presents its leaf alone.
func (a Authority) ClientCert(t testing.TB, tid tenant.ID, comp string) tls.Certificate {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der := a.Sign(t, &x509.Certificate{
		URIs:        fleet.URIs(tid, "connector", comp),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, KeyUsage: x509.KeyUsageDigitalSignature,
	}, k.Public())
	kder, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}))
	if err != nil {
		t.Fatal(err)
	}
	return pair
}

// Methods is the auth class of every method of sd, the generated fleet contract's service
// descriptor: Enroll public, everything else a client certificate. It is derived from the
// descriptor, so an RPC added to fleet.proto is covered by every test that uses it without being
// listed. (The descriptor is a parameter because the kernel does not import the generated code.)
func Methods(sd grpc.ServiceDesc) map[string]gateway.AuthClass {
	m := map[string]gateway.AuthClass{}
	for _, md := range sd.Methods {
		m["/"+sd.ServiceName+"/"+md.MethodName] = gateway.ClassClientCert
	}
	for _, st := range sd.Streams {
		m["/"+sd.ServiceName+"/"+st.StreamName] = gateway.ClassClientCert
	}
	m[gateway.EnrollMethod] = gateway.ClassPublic
	return m
}

// CAs is a static tenant-to-client-CA table for gateway.Config.CAs.
type CAs map[tenant.ID][]*x509.Certificate

// TenantCAs returns tid's client CAs.
func (c CAs) TenantCAs(_ context.Context, tid tenant.ID) ([]*x509.Certificate, error) {
	return c[tid], nil
}

// Components is an in-memory component registry for gateway.Config.Components: every component is
// usable until Revoke names it.
type Components struct {
	mu      sync.Mutex
	revoked map[string]bool
}

// Revoke makes component id unusable.
func (c *Components) Revoke(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.revoked == nil {
		c.revoked = map[string]bool{}
	}
	c.revoked[id] = true
}

// Usable reports whether id's component has not been revoked.
func (c *Components) Usable(_ context.Context, id fleet.Identity) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return !c.revoked[id.ComponentID], nil
}

// Current is Usable: the registry has no certificate rotation.
func (c *Components) Current(ctx context.Context, id fleet.Identity) (bool, error) {
	return c.Usable(ctx, id)
}
