package ad

import (
	"crypto/x509"
	"testing"
)

func TestConfigForDC(t *testing.T) {
	pool := x509.NewCertPool()
	cfg := Config{Servers: []string{"10.0.0.1", "10.0.0.2"}, ServerName: "dc0.corp.example", RootCAs: pool}
	got := cfg.ForDC("dc2.corp.example")
	if len(got.Servers) != 1 || got.Servers[0] != "dc2.corp.example" || got.ServerName != "" || got.RootCAs != pool {
		t.Fatalf("%+v", got)
	}
	if cfg.ServerName != "dc0.corp.example" || len(cfg.Servers) != 2 {
		t.Fatal("input config mutated")
	}
}
