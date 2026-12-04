package fleetproof

import (
	"crypto/x509"
	"encoding/pem"
)

const compID = "11111111-2222-4333-8444-555555555555"

func pemOf(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}
