package connector

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/skenzeriq/activediq/internal/connector/ad"
	"github.com/skenzeriq/activediq/internal/connector/provider"
	adprov "github.com/skenzeriq/activediq/internal/connector/provider/ad"
	"github.com/skenzeriq/activediq/internal/connector/rights"
	"github.com/skenzeriq/activediq/internal/connector/service"
	"github.com/skenzeriq/activediq/internal/connector/write"
	"github.com/skenzeriq/activediq/internal/directory/attr/guid"
	"github.com/skenzeriq/activediq/internal/directory/dn"
	"github.com/skenzeriq/activediq/internal/directory/ldapfilter"
	"github.com/skenzeriq/activediq/internal/platform/secret"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// backend is the connector's service over one AD session, and what releases it.
type backend struct {
	svc   *service.Service
	close func()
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
	return ad.Config{Servers: loc.Servers, ServerName: loc.ServerName, RootCAs: pool, PageSize: ad.DefaultPageSize,
		Kerberos: &ad.Kerberos{Principal: loc.Kerberos.Principal, Realm: loc.Kerberos.Realm,
			Keytab: secret.FromBytes(kt), KDCs: loc.Kerberos.KDCs}}, nil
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

// openBackend binds the AD session and builds the service over it. Every handler works on the one
// session, hence one DC (the pin / precondition checks depend on it). The durable files in DataDir are
// opened as they are: an existing baseline is the epoch the connector continues.
func openBackend(ctx context.Context, loc Local, log *slog.Logger) (*backend, error) {
	cfg, err := adConfig(loc)
	if err != nil {
		return nil, err
	}
	// The state directory was created or verified (parent included) by run before this; the baseline and
	// records are opened through ownerfile.Dir on every use, which repeats the parent check (T-1339).
	sess, err := ad.Open(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("connector: open directory session: code %s", ad.CodeOf(err))
	}
	ok := false
	defer func() {
		if !ok {
			_ = sess.Close()
		}
	}()
	rd, err := sess.RootDSE(ctx)
	if err != nil {
		return nil, fmt.Errorf("connector: rootDSE: code %s", ad.CodeOf(err))
	}
	// The directory identity is the forest root NC head's objectGUID, read from the DC.
	rootRef, err := dn.ParseObjectRef(rd.RootDomainNamingContext)
	if err != nil {
		return nil, errors.New("connector: root naming context is not a DN")
	}
	head, err := sess.Read(ctx, rootRef, []string{"objectGUID"}, ad.ReadOptions{})
	if err != nil {
		return nil, fmt.Errorf("connector: read forest root: code %s", ad.CodeOf(err))
	}
	g, err := head.GUID()
	if err != nil {
		return nil, errors.New("connector: forest root has no objectGUID")
	}
	ident := &connectorv1.DirectoryIdentity{Identity: &connectorv1.DirectoryIdentity_AdForest{
		AdForest: &connectorv1.AdForestIdentity{ForestRootNcGuid: provider.GUIDToWire(g)}}}
	domRef, err := dn.ParseObjectRef(rd.DefaultNamingContext)
	if err != nil {
		return nil, errors.New("connector: default naming context is not a DN")
	}
	self, err := selfRef(ctx, sess, domRef, loc.Kerberos.Principal)
	if err != nil {
		return nil, err
	}

	prov := adprov.NewADProvider(sess, nil, ident, &filePins{path: filepath.Join(loc.DataDir, pinsFile)})
	prov.Self = self
	// Per-DC reads open one short-lived session per named DC with the same keytab identity; the opener
	// dials that host only (Servers is exactly [host]), so it never falls back to another DC.
	prov.OpenDC = func(ctx context.Context, host string) (*ad.Session, error) {
		return ad.Open(ctx, perDCConfig(cfg, host))
	}
	gate, err := newGate(filepath.Join(loc.DataDir, ratchetFile), log)
	if err != nil {
		return nil, errors.New("connector: write gate")
	}
	epoch := rights.NewEpochState(rights.FileBaselineStore{Dir: loc.DataDir, Name: baselineFile},
		rights.FileRecordSink{Dir: loc.DataDir, Name: recordsFile}, nil)
	svc, err := service.New(prov, service.Deps{Gate: gate, Epoch: epoch, Self: self, ConnectionID: loc.ConnectionID, Log: log})
	if err != nil {
		return nil, errors.New("connector: service")
	}
	ok = true
	return &backend{svc: svc, close: func() { _ = sess.Close() }}, nil
}

// perDCConfig is the session config for one named DC: it dials that host only, and the TLS name and
// the Kerberos SPN are that host's own name (ServerName cleared), never the configured DC's.
func perDCConfig(cfg ad.Config, host string) ad.Config {
	cfg.Servers = []string{host}
	cfg.ServerName = ""
	return cfg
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
