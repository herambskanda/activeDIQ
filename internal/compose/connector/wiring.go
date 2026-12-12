package connector

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"

	"github.com/skenzeriq/activediq/internal/connector/ad"
	"github.com/skenzeriq/activediq/internal/connector/provider"
	adprov "github.com/skenzeriq/activediq/internal/connector/provider/ad"
	"github.com/skenzeriq/activediq/internal/connector/rights"
	"github.com/skenzeriq/activediq/internal/connector/service"
	"github.com/skenzeriq/activediq/internal/connector/write"
	"github.com/skenzeriq/activediq/internal/directory/dn"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// build is what the connector keeps for the life of the process. A re-dial is not a restart: the
// write gate, the tier0 baseline, the C13 pins and the refused-credential latch outlive the session.
type build struct {
	loc   Local // the configuration at start; ConnectionID, DataDir and EnrollmentDir stay fixed
	log   *slog.Logger
	guard *Guard
	gate  *write.GateBook
	epoch *rights.EpochState
	pins  *filePins
	// binding admits one bind at a time, so that after a refusal no other bind is already under way.
	binding chan struct{}
}

// newBuild opens the durable files in DataDir as they are: an existing baseline is the epoch the
// connector continues. The state directory was created or verified (parent included) by run before
// this; the baseline and records are opened through ownerfile.Dir on every use, which repeats the
// parent check (T-1339).
func newBuild(loc Local, log *slog.Logger) (*build, error) {
	gate, err := newGate(filepath.Join(loc.DataDir, ratchetFile), log)
	if err != nil {
		return nil, errors.New("connector: write gate")
	}
	return &build{loc: loc, log: log, guard: NewGuard(credentialFingerprint(loc)), gate: gate,
		epoch: rights.NewEpochState(rights.FileBaselineStore{Dir: loc.DataDir, Name: baselineFile},
			rights.FileRecordSink{Dir: loc.DataDir, Name: recordsFile}, nil),
		pins: &filePins{path: filepath.Join(loc.DataDir, pinsFile)}, binding: make(chan struct{}, 1)}, nil
}

// openBackend serves the connector over a directory session that is replaced when it dies.
func openBackend(ctx context.Context, loc Local, log *slog.Logger) (*backend, error) {
	b, err := newBuild(loc, log)
	if err != nil {
		return nil, err
	}
	return b.serve(ctx, b.open)
}

// serve makes the first open now (a DC that is down at start fails the start) and re-dials after it.
//
// A refused first open leaves DataDir/refused.mark and returns ErrCredentialRefused, so a supervisor
// that restarts the process does not bind again with the same keytab (decision 4): a start that finds a
// mark for the same credential files returns the error without calling open. A mark for other files is
// emptied and the start proceeds. A DC that is merely unreachable leaves no mark.
func (b *build) serve(ctx context.Context, open func(context.Context) (service.Backend, error)) (*backend, error) {
	if fp, err := b.guard.Fingerprint(); err == nil { // unreadable files: open refuses without binding
		state, err := checkRefusedMark(b.loc.DataDir, fp)
		if err != nil {
			return nil, err
		}
		switch state {
		case markHolds:
			b.log.Warn("connector: credential refused at an earlier start and the keytab and configuration are unchanged; fix them or the account, or delete DataDir/" + refusedMarkFile)
			return nil, ErrCredentialRefused
		case markStale:
			if err := clearRefusedMark(b.loc.DataDir); err != nil {
				return nil, fmt.Errorf("connector: clear stale %s: %w", refusedMarkFile, err)
			}
		}
	}
	r, err := service.NewRedialer(ctx, open, service.WithGuard(b.guard))
	if err != nil {
		if errors.Is(err, service.ErrCredentialRefused) {
			if fp, ok := b.guard.Refusal(); ok {
				if werr := writeRefusedMark(b.loc.DataDir, fp); werr != nil {
					b.log.Error("connector: could not write " + refusedMarkFile + "; a restart will bind again")
				}
			}
			return nil, err // wraps ErrCredentialRefused
		}
		return nil, err
	}
	return &backend{server: r.Server(), close: r.Close}, nil
}

// credentialFingerprint covers the local configuration file and the keytab it names now.
func credentialFingerprint(loc Local) func() (string, error) {
	return func() (string, error) {
		var paths []string
		keytab := loc.Kerberos.KeytabFile
		if loc.path != "" {
			paths = append(paths, loc.path)
			if now, err := LoadLocal(loc.path); err == nil {
				keytab = now.Kerberos.KeytabFile
			}
		}
		return FileFingerprint(append(paths, keytab)...)()
	}
}

// reload is the configuration for a new session: the DCs, TLS and Kerberos settings are read again;
// everything tied to the enrolment keeps its value from the start. Its errors carry no file content.
func (b *build) reload() (Local, error) {
	if b.loc.path == "" {
		return b.loc, nil
	}
	now, err := LoadLocal(b.loc.path)
	if err != nil {
		return Local{}, errors.New("connector: local configuration is not usable on re-read")
	}
	if now.ConnectionID != b.loc.ConnectionID || now.DataDir != b.loc.DataDir || now.EnrollmentDir != b.loc.EnrollmentDir {
		b.log.Warn("connector: a change to connection_id, data_dir or enrollment_dir is ignored until restart")
	}
	cur := b.loc
	cur.Servers, cur.ServerName, cur.CAFile, cur.Kerberos = now.Servers, now.ServerName, now.CAFile, now.Kerberos
	return cur, nil
}

// reading is what one bind uses, read from the files at one moment.
type reading struct {
	fp  string
	loc Local
	cfg ad.Config // holds the keytab: whoever takes the reading destroys it
}

// credentials reads what one bind needs. The fingerprint is taken BEFORE the files are read, so a
// keytab replaced in between differs from the stored value and clears the latch.
func (b *build) credentials() (reading, error) {
	fp, fperr := b.guard.Fingerprint()
	loc, err := b.reload()
	if err != nil {
		return reading{}, err
	}
	cfg, err := adConfig(loc)
	if err != nil {
		return reading{}, err
	}
	if fperr != nil { // a refusal without a fingerprint could never be cleared: do not bind
		cfg.Kerberos.Keytab.Destroy()
		return reading{}, errors.New("connector: credential files unreadable")
	}
	return reading{fp: fp, loc: loc, cfg: cfg}, nil
}

// refused is the error of an open that the latch holds off.
func refused() error {
	return fmt.Errorf("%w: %w", ad.NewError(ad.CodeBindFailed), service.ErrCredentialRefused)
}

// connect is the one place the connector binds, and the only caller of Guard.Record: each bind is
// recorded once, and none starts while the Guard is latched. read says where to dial; it is called
// again once the gate is taken, and the identity and fingerprint of that second reading are the ones
// bound and recorded, however long the wait was. The returned Local is the reading bound with.
func (b *build) connect(ctx context.Context, read func() (reading, error), dc string) (*ad.Session, Local, error) {
	first, err := read()
	if err != nil {
		return nil, Local{}, err
	}
	defer first.cfg.Kerberos.Keytab.Destroy()
	cfg, fp, loc := first.cfg, first.fp, first.loc
	if dc != "" {
		cfg = cfg.ForDC(dc)
	}
	bound := false
	cfg.BindGate = func(ctx context.Context) (*ad.Kerberos, func(error), error) {
		select {
		case b.binding <- struct{}{}:
		case <-ctx.Done():
			return nil, nil, ad.NewError(ad.CodeCanceled)
		}
		if latched, _ := b.guard.Latched(); latched {
			<-b.binding
			return nil, nil, refused()
		}
		now, err := read()
		if err != nil {
			<-b.binding
			return nil, nil, fmt.Errorf("%w: %w", ad.NewError(ad.CodeBindFailed), err)
		}
		fp, loc = now.fp, now.loc
		return now.cfg.Kerberos, func(err error) {
			bound = true
			now.cfg.Kerberos.Keytab.Destroy()
			b.record(err, fp)
			<-b.binding
		}, nil
	}
	sess, err := ad.Open(ctx, cfg)
	// An unusable keytab is refused before any bind. Nothing can lock out, but it must not spin.
	if !bound && ad.CodeOf(err) == ad.CodeInvalidArgument {
		b.record(err, fp)
	}
	return sess, loc, err
}

// record notes one outcome in the Guard. A network failure or a transient KDC error says nothing
// about the credential and is not recorded. err is a package ad error: fixed text and codes only.
func (b *build) record(err error, fp string) {
	var class service.FailureClass
	switch {
	case err == nil:
		class = service.OpenOK
	case ad.CredentialRefused(err), ad.CodeOf(err) == ad.CodeInvalidArgument:
		class = service.CredentialRefused
	case ad.CredentialUnclassified(err):
		class = service.CredentialUnclassified
	default:
		return
	}
	was, _ := b.guard.Latched()
	b.guard.Record(class, fp)
	if latched, reason := b.guard.Latched(); latched && !was {
		b.log.Warn("connector: "+reason, "err", err)
	}
}

// open is one directory session and the connector service over it. Its errors carry codes, never
// values.
func (b *build) open(ctx context.Context) (service.Backend, error) {
	if latched, _ := b.guard.Latched(); latched {
		return service.Backend{}, refused()
	}
	sess, loc, err := b.connect(ctx, b.credentials, "")
	if err != nil {
		if latched, _ := b.guard.Latched(); latched {
			return service.Backend{}, fmt.Errorf("connector: open directory session: code %s: %w", ad.CodeOf(err), service.ErrCredentialRefused)
		}
		if ad.CodeOf(err) == "" {
			return service.Backend{}, err // reading the local files failed: fixed text, nothing was dialled
		}
		return service.Backend{}, fmt.Errorf("connector: open directory session: code %s", ad.CodeOf(err))
	}
	be, err := b.assemble(ctx, sess, loc)
	if err != nil {
		_ = sess.Close()
		return service.Backend{}, err
	}
	return be, nil
}

// openDC opens a session to one named DC for a per-DC read, behind the same latch as the main
// session. It reads the credential files again, so that what it binds with is what it fingerprinted.
// The opener dials that host only (Servers is exactly [host]), so it never falls back to another DC.
func (b *build) openDC(ctx context.Context, session LocalKerberos, host string) (*ad.Session, error) {
	if latched, _ := b.guard.Latched(); latched {
		return nil, refused()
	}
	sess, _, err := b.connect(ctx, func() (reading, error) {
		r, err := b.credentials()
		if err != nil {
			return reading{}, err
		}
		// A changed identity takes effect with a new session, never beside the current one.
		if r.loc.Kerberos.Principal != session.Principal || r.loc.Kerberos.Realm != session.Realm {
			r.cfg.Kerberos.Keytab.Destroy()
			return reading{}, ad.NewError(ad.CodeBindFailed)
		}
		return r, nil
	}, host)
	return sess, err
}

// assemble builds the service over one bound session. Every handler works on that session, hence one
// DC (the pin / precondition checks depend on it).
func (b *build) assemble(ctx context.Context, sess *ad.Session, loc Local) (service.Backend, error) {
	rd, err := sess.RootDSE(ctx)
	if err != nil {
		return service.Backend{}, fmt.Errorf("connector: rootDSE: code %s", ad.CodeOf(err))
	}
	// The directory identity is the forest root NC head's objectGUID, read from the DC.
	rootRef, err := dn.ParseObjectRef(rd.RootDomainNamingContext)
	if err != nil {
		return service.Backend{}, errors.New("connector: root naming context is not a DN")
	}
	head, err := sess.Read(ctx, rootRef, []string{"objectGUID"}, ad.ReadOptions{})
	if err != nil {
		return service.Backend{}, fmt.Errorf("connector: read forest root: code %s", ad.CodeOf(err))
	}
	g, err := head.GUID()
	if err != nil {
		return service.Backend{}, errors.New("connector: forest root has no objectGUID")
	}
	ident := &connectorv1.DirectoryIdentity{Identity: &connectorv1.DirectoryIdentity_AdForest{
		AdForest: &connectorv1.AdForestIdentity{ForestRootNcGuid: provider.GUIDToWire(g)}}}
	domRef, err := dn.ParseObjectRef(rd.DefaultNamingContext)
	if err != nil {
		return service.Backend{}, errors.New("connector: default naming context is not a DN")
	}
	self, err := selfRef(ctx, sess, domRef, loc.Kerberos.Principal)
	if err != nil {
		return service.Backend{}, err
	}

	prov := b.provider(sess, ident, self, loc.Kerberos)
	svc, err := service.New(prov, service.Deps{Gate: b.gate, Epoch: b.epoch, Self: self, ConnectionID: b.loc.ConnectionID, Log: b.log})
	if err != nil {
		return service.Backend{}, errors.New("connector: service")
	}
	return service.Backend{Server: svc.Server(), Dead: sess.Dead, Close: func() { _ = sess.Close() },
		Identity: ident, Self: self}, nil
}

// provider is the AD provider over one session, with the connector's durable pins and the per-DC
// opener that goes through the latch.
func (b *build) provider(sess *ad.Session, ident *connectorv1.DirectoryIdentity, self dn.ObjectRef, session LocalKerberos) *adprov.ADProvider {
	prov := adprov.NewADProvider(sess, nil, ident, b.pins)
	prov.Self = self
	prov.OpenDC = func(ctx context.Context, host string) (*ad.Session, error) {
		return b.openDC(ctx, session, host)
	}
	return prov
}
