package connector

import (
	"bufio"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"google.golang.org/grpc/credentials"

	"github.com/skenzeriq/activediq/internal/compose/config"
	"github.com/skenzeriq/activediq/internal/compose/enrolbind"
	"github.com/skenzeriq/activediq/internal/platform/fleet"
	"github.com/skenzeriq/activediq/internal/platform/fleet/dial"
	"github.com/skenzeriq/activediq/internal/platform/ownerfile"
)

var (
	// ErrAlreadyEnrolled: a usable enrolment exists; it is never overwritten.
	ErrAlreadyEnrolled = errors.New("connector: already enrolled; remove the enrollment_dir to enrol again")
	// ErrNotConnectorToken: the token belongs to another kind of component.
	ErrNotConnectorToken = errors.New("connector: the token is not a connector token")
	// ErrToken: no usable enrolment token. It never carries the input.
	ErrToken = errors.New("connector: no usable enrolment token")
)

const (
	maxTokenBytes = 4 << 10
	enrolTimeout  = time.Minute
)

// ReadEnrolToken returns the single-use token: the first line of stdin, or, when path is set, the whole
// of that file, which must be readable by this identity only and sit in a directory that is too. The
// token never travels in argv or the environment.
func ReadEnrolToken(stdin io.Reader, path string) (string, error) {
	var raw string
	if path == "" {
		line, err := bufio.NewReader(io.LimitReader(stdin, maxTokenBytes+1)).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return "", fmt.Errorf("%w: reading standard input", ErrToken)
		}
		raw = line
	} else {
		abs, err := filepath.Abs(path)
		if err != nil {
			return "", fmt.Errorf("%w: token file path", ErrToken)
		}
		d, err := ownerfile.OpenDir(filepath.Dir(abs), ownerfile.TrustAdministrators())
		if err != nil {
			return "", fmt.Errorf("%w: the token file must exist and be readable by this identity only", ErrToken)
		}
		defer d.Close()
		b, err := d.ReadFile(filepath.Base(abs))
		if err != nil {
			return "", fmt.Errorf("%w: the token file must exist and be readable by this identity only", ErrToken)
		}
		raw = string(b)
	}
	tok := strings.TrimSpace(raw)
	if tok == "" || len(raw) > maxTokenBytes || strings.ContainsFunc(tok, unicode.IsSpace) {
		return "", ErrToken
	}
	return tok, nil
}

// Enrol redeems the token at the server's fleet listener, verified against pin, and writes the state
// Run loads into the configured enrollment_dir. Run it as the connector's service identity: the state
// is restricted to the identity that wrote it. A failure persists nothing.
func Enrol(ctx context.Context, cfg config.Config, address, pin, token string) error {
	loc, err := LoadLocal(cfg.ConnectorConfigPath)
	if err != nil {
		return err
	}
	// Before the single-use token is spent.
	if _, err := dial.Load(loc.EnrollmentDir); err == nil {
		return ErrAlreadyEnrolled
	}
	ctx, cancel := context.WithTimeout(ctx, enrolTimeout)
	defer cancel()
	_, err = dial.Enroll(ctx, dial.Material{Address: address, Token: token, Pin: pin}, loc.EnrollmentDir, connectorExchange)
	return err
}

// connectorExchange refuses a certificate of another component kind before anything is written.
func connectorExchange(ctx context.Context, creds credentials.TransportCredentials, addr, token string, csr []byte) (dial.Response, error) {
	r, err := enrolbind.Exchange(ctx, creds, addr, token, csr)
	if err != nil {
		return dial.Response{}, err
	}
	leaf, err := x509.ParseCertificate(r.LeafDER)
	if err != nil {
		return dial.Response{}, dial.ErrLeaf
	}
	if id, err := fleet.IdentityOf(leaf); err != nil || id.Kind != fleet.KindConnector {
		return dial.Response{}, ErrNotConnectorToken
	}
	return r, nil
}
