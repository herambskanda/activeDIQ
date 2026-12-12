package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestEgressAllowList(t *testing.T) {
	c, err := Load(envMap(map[string]string{EnvEgressAllow: "127.0.0.1/32, 10.1.2.3/16"}))
	if err != nil || len(c.EgressAllow) != 2 || c.EgressAllow[1].String() != "10.1.0.0/16" {
		t.Fatalf("%v %v", c.EgressAllow, err)
	}
	if c, err := Load(envMap(nil)); err != nil || c.EgressAllow != nil || c.EgressRootCAs != nil {
		t.Fatalf("unset: %v %v", c.EgressAllow, err)
	}
	for _, bad := range []string{"169.254.169.254/32", "0.0.0.0/0", "127.0.0.1", "10.0.0.0/8,", "localhost/32"} {
		if _, err := Load(envMap(map[string]string{EnvEgressAllow: bad})); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func testCA(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestEgressCAFile_KeepsSystemRoots(t *testing.T) {
	dir := t.TempDir()
	load := func(content []byte) (Config, error) {
		p := filepath.Join(dir, "ca.pem")
		if err := os.WriteFile(p, content, 0o600); err != nil {
			t.Fatal(err)
		}
		return Load(envMap(map[string]string{EnvEgressCAFile: p}))
	}
	ca := testCA(t)
	c, err := load(ca)
	if err != nil {
		t.Fatal(err)
	}
	want, err := x509.SystemCertPool()
	if err != nil {
		t.Fatal(err)
	}
	want.AppendCertsFromPEM(ca)
	if !c.EgressRootCAs.Equal(want) {
		t.Fatal("the pool is not the system roots plus the file")
	}
	for name, content := range map[string][]byte{
		"empty":         nil,
		"not PEM":       []byte("hello"),
		"a key":         pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("x")}),
		"damaged block": append(append([]byte{}, ca...), "-----BEGIN CERTIFICATE-----\nzz\n"...),
	} {
		if _, err := load(content); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for _, p := range []string{"ca.pem", filepath.Join(dir, "absent")} {
		if _, err := Load(envMap(map[string]string{EnvEgressCAFile: p})); err == nil {
			t.Errorf("%q: accepted", p)
		}
	}
}

func envMap(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
