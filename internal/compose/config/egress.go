package config

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/skenzeriq/activediq/internal/platform/egress"
)

// maxCAFile bounds the operator's CA bundle; a full public root bundle is about 200 KiB.
const maxCAFile = 1 << 20

// loadEgress reads EnvEgressAllow and EnvEgressCAFile. Either one being wrong refuses start-up.
func (c *Config) loadEgress(getenv func(string) string) error {
	if v := getenv(EnvEgressAllow); v != "" {
		for part := range strings.SplitSeq(v, ",") {
			p, err := netip.ParsePrefix(strings.TrimSpace(part))
			if err != nil {
				return fmt.Errorf("%s: %q is not a CIDR range", EnvEgressAllow, strings.TrimSpace(part))
			}
			c.EgressAllow = append(c.EgressAllow, p.Masked())
		}
		// The client's own rules (metadata and translation ranges) are applied here, so there is one copy of them.
		if _, err := egress.New(egress.Config{Allow: c.EgressAllow}); err != nil {
			return fmt.Errorf("%s: %w", EnvEgressAllow, err)
		}
	}
	if v := getenv(EnvEgressCAFile); v != "" {
		pool, err := rootsWith(v)
		if err != nil {
			return fmt.Errorf("%s: %w", EnvEgressCAFile, err)
		}
		c.EgressCAFile, c.EgressRootCAs = v, pool
	}
	return nil
}

// rootsWith returns the system roots plus every certificate of the PEM file at path. A bare pool would
// replace the system roots and break every public destination. Anything in the file that is not a
// parsable certificate (a private key, a damaged block) refuses the whole file; no error holds its content.
func rootsWith(path string) (*x509.CertPool, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("must be an absolute path")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxCAFile+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxCAFile {
		return nil, fmt.Errorf("larger than %d bytes", maxCAFile)
	}
	pool, err := x509.SystemCertPool()
	if err != nil {
		return nil, fmt.Errorf("reading the system roots: %w", err)
	}
	n := 0
	for {
		var block *pem.Block
		if block, data = pem.Decode(data); block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, errors.New("holds a PEM block that is not a certificate")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, errors.New("holds a certificate that does not parse")
		}
		pool.AddCert(cert)
		n++
	}
	if n == 0 || strings.Contains(string(data), "-----BEGIN") {
		return nil, errors.New("no PEM certificate, or a damaged one")
	}
	return pool, nil
}
