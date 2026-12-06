package config_test

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/compose/config"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestLoad(t *testing.T) {
	c, err := config.Load(env(nil))
	if err != nil || c.LogLevel != slog.LevelInfo {
		t.Fatalf("default: got %v, %v; want info, nil", c.LogLevel, err)
	}
	c, err = config.Load(env(map[string]string{config.EnvLogLevel: "debug"}))
	if err != nil || c.LogLevel != slog.LevelDebug {
		t.Fatalf("debug: got %v, %v", c.LogLevel, err)
	}
	if _, err = config.Load(env(map[string]string{config.EnvLogLevel: "loud"})); err == nil {
		t.Fatal("an invalid log level must be an error")
	}
}

func TestLoadShutdownSettings(t *testing.T) {
	c, err := config.Load(env(map[string]string{config.EnvDatabaseDSN: "postgres://x", config.EnvInstanceID: "host-1"}))
	if err != nil || c.DatabaseDSN != "postgres://x" || c.InstanceID != "host-1" ||
		c.ShutdownGrace != config.DefaultShutdownGrace || c.StopTimeout != config.DefaultStopTimeout {
		t.Fatalf("defaults: %+v, %v", c, err)
	}
	c, err = config.Load(env(map[string]string{config.EnvShutdownGrace: "10s", config.EnvStopTimeout: "30s"}))
	if err != nil || c.ShutdownGrace.Seconds() != 10 {
		t.Fatalf("explicit: %+v, %v", c, err)
	}
	for name, m := range map[string]map[string]string{
		"grace twice reaches the stop timeout": {config.EnvShutdownGrace: "45s"},
		"default grace over a short timeout":   {config.EnvStopTimeout: "60s"},
		"unparsable grace":                     {config.EnvShutdownGrace: "soon"},
		"zero grace":                           {config.EnvShutdownGrace: "0s"},
		"negative stop timeout":                {config.EnvStopTimeout: "-5s"},
	} {
		if _, err := config.Load(env(m)); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestConfigNeverPrintsDSN(t *testing.T) {
	const secret = "s3ntinel-pw"
	c, err := config.Load(env(map[string]string{config.EnvDatabaseDSN: "postgres://u:" + secret + "@h/db"}))
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	slog.New(slog.NewJSONHandler(&buf, nil)).Info("config", "cfg", c)
	for name, out := range map[string]string{
		"%v": fmt.Sprintf("%v", c), "%+v": fmt.Sprintf("%+v", c), "%#v": fmt.Sprintf("%#v", c),
		"%v ptr": fmt.Sprintf("%v", &c), "slog": buf.String(),
	} {
		if strings.Contains(out, secret) {
			t.Errorf("%s leaks the DSN: %s", name, out)
		}
	}
	if !strings.Contains(buf.String(), "[redacted]") {
		t.Errorf("slog output lacks redaction marker: %s", buf.String())
	}
}

func TestLoadAPISettings(t *testing.T) {
	c, err := config.Load(env(nil))
	if err != nil || c.APIAddr != config.DefaultAPIAddr || c.APIBodyBudget != 64<<20 {
		t.Fatalf("defaults: %+v, %v", c, err)
	}
	c, err = config.Load(env(map[string]string{config.EnvAPIAddr: "127.0.0.1:9", config.EnvAPIBodyBudget: "1048576"}))
	if err != nil || c.APIAddr != "127.0.0.1:9" || c.APIBodyBudget != 1<<20 {
		t.Fatalf("explicit: %+v, %v", c, err)
	}
	for _, v := range []string{"0", "-5", "lots", "1.5"} {
		if _, err := config.Load(env(map[string]string{config.EnvAPIBodyBudget: v})); err == nil {
			t.Errorf("body budget %q must fail startup", v)
		}
	}
}

func TestAPIAddrNonLoopbackNeedsTLS(t *testing.T) {
	for _, a := range []string{"127.0.0.1:0", "127.0.0.2:8080", "[::1]:8080", "localhost:8080"} {
		if _, err := config.Load(env(map[string]string{config.EnvAPIAddr: a})); err != nil {
			t.Errorf("%q must be accepted: %v", a, err)
		}
	}
	for _, a := range []string{"0.0.0.0:9", ":8080", "[::]:8080", "10.0.0.5:8080", "example.com:8080", "8080"} {
		_, err := config.Load(env(map[string]string{config.EnvAPIAddr: a}))
		if err == nil || !strings.Contains(err.Error(), config.EnvAPIAddr) || !strings.Contains(err.Error(), config.EnvAPITLSDir) {
			t.Errorf("%q without TLS must be refused naming both variables: %v", a, err)
		}
		c, err := config.Load(env(map[string]string{config.EnvAPIAddr: a, config.EnvAPITLSDir: "/var/lib/activediq/tls"}))
		if a != "8080" && err != nil {
			t.Errorf("%q with TLS configured must be accepted: %v", a, err)
		}
		if err == nil && c.APITLSDir == "" {
			t.Errorf("%q: TLS dir not carried", a)
		}
	}
}

// T-0274 acceptance 3: the in-memory principal store with more than one node fails configuration.
func TestLoadPrincipalStore(t *testing.T) {
	c, err := config.Load(env(nil))
	if err != nil || c.Nodes != 1 || c.PrincipalStore != config.PrincipalStorePostgres {
		t.Fatalf("defaults = %d %q, %v; want 1 node on the shared store", c.Nodes, c.PrincipalStore, err)
	}
	if _, err := config.Load(env(map[string]string{config.EnvNodes: "3"})); err != nil {
		t.Errorf("three nodes on the shared store: %v", err)
	}
	if _, err := config.Load(env(map[string]string{config.EnvPrincipalStore: "memory"})); err != nil {
		t.Errorf("memory on one node: %v", err)
	}
	for name, m := range map[string]map[string]string{
		"memory on two nodes": {config.EnvPrincipalStore: "memory", config.EnvNodes: "2"},
		"unknown store":       {config.EnvPrincipalStore: "redis"},
		"zero nodes":          {config.EnvNodes: "0"},
		"junk nodes":          {config.EnvNodes: "many"},
	} {
		if _, err := config.Load(env(m)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestTrustedProxies(t *testing.T) {
	c, err := config.Load(func(k string) string {
		if k == config.EnvTrustedProxies {
			return "10.0.0.0/8, 192.0.2.1"
		}
		return ""
	})
	if err != nil || len(c.TrustedProxies) != 2 || c.TrustedProxies[1].String() != "192.0.2.1/32" {
		t.Fatalf("got %v, %v", c.TrustedProxies, err)
	}
	if c, _ := config.Load(func(string) string { return "" }); len(c.TrustedProxies) != 0 {
		t.Fatal("default must trust nothing")
	}
	for _, bad := range []string{"nope", "0.0.0.0/0", "::/0", "10.0.0.0/8, 0.0.0.0/0"} {
		if _, err := config.Load(func(k string) string {
			if k == config.EnvTrustedProxies {
				return bad
			}
			return ""
		}); err == nil {
			t.Fatalf("%q must fail startup", bad)
		}
	}
}

func TestAttestationSettings(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	if c, err := config.Load(env(nil)); err != nil || c.AttestClientID != "" {
		t.Fatalf("default: %+v %v", c, err)
	}
	ok := map[string]string{config.EnvAttestClientID: "app", config.EnvPublicURL: "https://diq.example.com"}
	if c, err := config.Load(env(ok)); err != nil || c.AttestClientID != "app" {
		t.Fatalf("configured: %v", err)
	}
	for name, m := range map[string]map[string]string{
		"client without url": {config.EnvAttestClientID: "app"},
		"http":               {config.EnvAttestClientID: "app", config.EnvPublicURL: "http://diq.example.com"},
		"path":               {config.EnvAttestClientID: "app", config.EnvPublicURL: "https://diq.example.com/x"},
		"userinfo":           {config.EnvAttestClientID: "app", config.EnvPublicURL: "https://u:p@diq.example.com"},
		"query":              {config.EnvAttestClientID: "app", config.EnvPublicURL: "https://diq.example.com/?a=b"},
	} {
		if _, err := config.Load(env(m)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// T-0853: the public URL is the WebAuthn relying party, so it stands alone.
func TestPublicURLAloneIsValid(t *testing.T) {
	c, err := config.Load(env(map[string]string{config.EnvPublicURL: "https://diq.example.com"}))
	if err != nil || c.PublicURL != "https://diq.example.com" || c.AttestClientID != "" {
		t.Fatalf("%+v, %v", c, err)
	}
}

func TestAttestClientIDNeedsPublicURL(t *testing.T) {
	if _, err := config.Load(env(map[string]string{config.EnvAttestClientID: "app"})); err == nil {
		t.Fatal("an attestation client ID without a public URL was accepted")
	}
}

func TestPublicURLMustBeHTTPSOrigin(t *testing.T) {
	for _, bad := range []string{"http://diq.example.com", "https://diq.example.com/x", "https://u:p@diq.example.com", "https://diq.example.com/?a=b", "https://diq.example.com/#f", "diq.example.com", "https://"} {
		if _, err := config.Load(env(map[string]string{config.EnvPublicURL: bad})); err == nil {
			t.Errorf("%q accepted with no attestation client", bad)
		}
	}
}

func TestOpsListenerSettings(t *testing.T) {
	ok := map[string]string{config.EnvOpsAddr: "127.0.0.1:9100", config.EnvOpsTokenFile: "/x/tok"}
	c, err := config.Load(env(ok))
	if err != nil || c.OpsAddr != "127.0.0.1:9100" || c.OpsTokenFile != "/x/tok" {
		t.Fatalf("valid: %+v, %v", c, err)
	}
	if c, err = config.Load(env(nil)); err != nil || c.OpsAddr != "" {
		t.Fatalf("default must be off: %+v, %v", c, err)
	}
	for name, m := range map[string]map[string]string{
		"addr without token":  {config.EnvOpsAddr: "127.0.0.1:9100"},
		"token without addr":  {config.EnvOpsTokenFile: "/x/tok"},
		"same as API":         {config.EnvOpsAddr: config.DefaultAPIAddr, config.EnvOpsTokenFile: "/x/tok"},
		"non-loopback no TLS": {config.EnvOpsAddr: "0.0.0.0:9100", config.EnvOpsTokenFile: "/x/tok"},
		"not host:port":       {config.EnvOpsAddr: "9100", config.EnvOpsTokenFile: "/x/tok"},
	} {
		if _, err := config.Load(env(m)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := config.Load(env(map[string]string{config.EnvOpsAddr: "0.0.0.0:9100", config.EnvOpsTokenFile: "/x/tok", config.EnvAPITLSDir: t.TempDir()})); err != nil {
		t.Errorf("non-loopback with TLS dir refused: %v", err)
	}
}

func TestSetupTTL(t *testing.T) {
	c, err := config.Load(env(nil))
	if err != nil || c.SetupTTL != config.DefaultSetupTTL {
		t.Fatalf("default: %v %v", c.SetupTTL, err)
	}
	if c, err = config.Load(env(map[string]string{config.EnvSetupTTL: "2s"})); err != nil || c.SetupTTL.Seconds() != 2 {
		t.Fatalf("2s: %v %v", c.SetupTTL, err)
	}
	for _, bad := range []string{"0s", "-1m", "soon", "25h"} {
		if _, err := config.Load(env(map[string]string{config.EnvSetupTTL: bad})); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// T-0665: the connector's local configuration file path is carried from its variable, unset by default.
func TestConnectorConfigPathFromEnv(t *testing.T) {
	c, err := config.Load(env(map[string]string{}))
	if err != nil || c.ConnectorConfigPath != "" {
		t.Fatalf("default: %q %v", c.ConnectorConfigPath, err)
	}
	c, err = config.Load(env(map[string]string{config.EnvConnectorConfig: "/etc/diq/connector.json"}))
	if err != nil || c.ConnectorConfigPath != "/etc/diq/connector.json" {
		t.Fatalf("set: %q %v", c.ConnectorConfigPath, err)
	}
}

// T-0861: the public URL is canonicalised once, at load; every consumer sees only the canonical origin.
func TestPublicURLIsCanonicalised(t *testing.T) {
	for in, want := range map[string]struct{ origin, rp string }{
		"https://DIQ.Example.com:443":                         {"https://diq.example.com", "diq.example.com"},
		"https://diq.example.com:443/":                        {"https://diq.example.com", "diq.example.com"},
		"HTTPS://Diq.Example.COM/":                            {"https://diq.example.com", "diq.example.com"},
		"https://diq.example.com:":                            {"https://diq.example.com", "diq.example.com"},
		"https://diq.example.com:8443":                        {"https://diq.example.com:8443", "diq.example.com"},
		"https://DIQ:08443":                                   {"https://diq:8443", "diq"},
		"https://xn--dq-8ma.example.com":                      {"https://xn--dq-8ma.example.com", "xn--dq-8ma.example.com"},
		"https://a-b.c--d.example.com":                        {"https://a-b.c--d.example.com", "a-b.c--d.example.com"},
		"https://" + strings.Repeat("a", 63) + ".example.com": {"https://" + strings.Repeat("a", 63) + ".example.com", strings.Repeat("a", 63) + ".example.com"},
	} {
		got, err := config.ParsePublicURL(in)
		if err != nil || got.Origin != want.origin || got.RPID != want.rp {
			t.Errorf("%s: %+v, %v", in, got, err)
		}
		c, err := config.Load(env(map[string]string{config.EnvPublicURL: in}))
		if err != nil || c.PublicURL != want.origin {
			t.Errorf("%s: Load kept %q, %v", in, c.PublicURL, err)
		}
	}
}

// T-0861: a host no browser can satisfy as an RP ID stops start-up, and the error names the variable.
func TestPublicURLMustBeADomain(t *testing.T) {
	for _, bad := range []string{
		"https://10.0.0.5", "https://10.0.0.5:8443", "https://[::1]", "https://[2001:db8::1]:8443", "https://[fe80::1%25eth0]",
		"https://127.1", "https://0x7f.1", "https://2130706433", "https://diq.example.com.", "https://diq.example.com.:8443",
		"https://diq..example.com", "https://dïq.example.com", "https://diq.example.com:0", "https://diq.example.com:99999",
		// T-0890: anything outside [a-z0-9.-] per label, edge hyphens, over-long labels and hosts.
		"https://diq.example.com\"><x", "https://diq.exa'mple.com", "https://diq.example.com;evil", "https://*.example.com",
		"https://-diq.example.com", "https://diq-.example.com", "https://diq_ex.com", "https://diq.exa mple.com",
		"https://" + strings.Repeat("a", 64) + ".example.com",
		// T-1013: xn-- labels that are not valid punycode A-labels.
		"https://xn--zz.example.com", "https://xn--.example.com", "https://xn--a-.example.com", "https://diq.xn--zz",
		"https://" + strings.Repeat(strings.Repeat("a", 60)+".", 5) + "com",
	} {
		_, err := config.Load(env(map[string]string{config.EnvPublicURL: bad}))
		if err == nil {
			t.Errorf("%q accepted", bad)
			continue
		}
		if !strings.Contains(err.Error(), config.EnvPublicURL) {
			t.Errorf("%q: error does not name %s: %v", bad, config.EnvPublicURL, err)
		}
	}
	if _, err := config.Load(env(map[string]string{config.EnvPublicURL: "https://u:secret@10.0.0.5"})); err == nil || strings.Contains(err.Error(), "secret") {
		t.Errorf("credentials echoed or accepted: %v", err)
	}
}

// T-0890: a host of exactly 253 bytes is accepted, 254 is refused.
func TestPublicURLHostLengthBoundary(t *testing.T) {
	// 63+1+63+1+63+1+61 = 253
	ok := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 61)
	if len(ok) != 253 {
		t.Fatalf("fixture is %d bytes", len(ok))
	}
	if _, err := config.ParsePublicURL("https://" + ok); err != nil {
		t.Errorf("253-byte host refused: %v", err)
	}
	_, err := config.Load(env(map[string]string{config.EnvPublicURL: "https://" + ok + "e"}))
	if err == nil || !strings.Contains(err.Error(), config.EnvPublicURL) {
		t.Errorf("254-byte host: %v", err)
	}
}
