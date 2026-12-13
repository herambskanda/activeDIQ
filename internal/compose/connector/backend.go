package connector

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"os"

	"github.com/skenzeriq/activediq/internal/connector/ad"
	"github.com/skenzeriq/activediq/internal/connector/write"
	"github.com/skenzeriq/activediq/internal/directory/attr/guid"
	"github.com/skenzeriq/activediq/internal/directory/dn"
	"github.com/skenzeriq/activediq/internal/directory/ldapfilter"
	"github.com/skenzeriq/activediq/internal/platform/secret"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// backend is the connector's served side and what releases it.
type backend struct {
	server connectorv1.ConnectorServer
	close  func()
}

const maxKeytabBytes = 64 << 10

// Files of the data directory. All of them survive a restart and are reloaded, never rebuilt.
const (
	baselineFile = "baseline.json"    // rights.EpochState: the reported tier0 set of the current epoch
	recordsFile  = "records.log"      // tier0 shrink / baseline-missing records
	ratchetFile  = "gate-ratchet.log" // write.GateBook ratchet appends
	pinsFile     = "c13-pins.json"    // C13 group pins
)

// adConfig is the session configuration for loc: LDAPS to the configured DCs with the customer CA,
// bound by SASL GSSAPI with the keytab identity and channel binding. There is no password credential,
// no plaintext or unvalidated option, and the keytab is held only as a secret.Secret.
func adConfig(loc Local) (ad.Config, error) {
	pem, err := readLimited(loc.CAFile, 1<<20)
	if err != nil {
		return ad.Config{}, errors.New("connector: ca_file unreadable")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return ad.Config{}, errors.New("connector: ca_file is not valid PEM")
	}
	kt, err := readLimited(loc.Kerberos.KeytabFile, maxKeytabBytes)
	if err != nil || len(kt) == 0 {
		return ad.Config{}, errors.New("connector: keytab unreadable")
	}
	// CloseOnTimeout: a request cut off by the network closes the connection, so the next call re-dials.
	key := secret.FromBytes(kt) // a copy: the read buffer is wiped, and the binder destroys the Secret
	clear(kt)
	return ad.Config{Servers: loc.Servers, ServerName: loc.ServerName, RootCAs: pool, PageSize: ad.DefaultPageSize,
		CloseOnTimeout: true,
		Kerberos: &ad.Kerberos{Principal: loc.Kerberos.Principal, Realm: loc.Kerberos.Realm,
			Keytab: key, KDCs: loc.Kerberos.KDCs}}, nil
}

func readLimited(path string, max int64) ([]byte, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > max {
		return nil, errors.New("unusable file")
	}
	return os.ReadFile(path)
}

// newGate builds the write gate over the ratchet baseline file. The baseline reports an access
// correction (contract §8.3a "baseline_acl_corrected") to the connector's local log, so a widened
// file is never narrowed silently.
func newGate(path string, log *slog.Logger) (*write.GateBook, error) {
	fb, err := write.NewFileBaseline(path, write.SlogRecorder{L: log})
	if err != nil {
		return nil, err
	}
	return write.NewGateBook(fb, nil)
}

// selfRef resolves the service account the session is bound as (its objectGUID) by sAMAccountName,
// which for a gMSA is the keytab principal with its trailing $.
func selfRef(ctx context.Context, sess *ad.Session, domain dn.ObjectRef, account string) (dn.ObjectRef, error) {
	an, err := ldapfilter.ParseAttrName("sAMAccountName", ad.DefaultSchema())
	if err != nil {
		return dn.ObjectRef{}, errors.New("connector: identity filter")
	}
	var found *guid.GUID
	err = sess.Search(ctx, ad.SearchRequest{Base: domain, Scope: ad.ScopeSubtree,
		Filter: ldapfilter.Eq(an, ldapfilter.String(account)), Attributes: []string{"objectGUID"}}, func(e *ad.Entry) error {
		eg, gerr := e.GUID()
		if gerr != nil {
			return gerr
		}
		if found != nil {
			return errors.New("ambiguous")
		}
		found = &eg
		return nil
	})
	if err != nil {
		return dn.ObjectRef{}, fmt.Errorf("connector: resolve service account: code %s", ad.CodeOf(err))
	}
	if found == nil {
		return dn.ObjectRef{}, errors.New("connector: service account not found by its account name")
	}
	return dn.GUIDRef(*found), nil
}
