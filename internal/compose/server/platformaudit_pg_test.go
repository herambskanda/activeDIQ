package server

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/audit/audittest"
	"github.com/skenzeriq/activediq/internal/platform/audit/chain"
	"github.com/skenzeriq/activediq/internal/platform/keys"
	"github.com/skenzeriq/activediq/internal/platform/secret"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

// platformRig is a migrated database with the real chainer and KEK provider behind the platform chain.
type platformRig struct {
	t   *testing.T
	d   *storetest.Database
	db  *store.DB
	ch  *audit.Chainer
	kek keys.Provider
}

func newPlatformRig(t *testing.T, s *storetest.Server, maxConns int32) *platformRig {
	t.Helper()
	d := s.NewMigratedDatabase(t)
	db, err := store.Open(context.Background(), store.Config{DSN: d.AppDSN(), MaxConns: maxConns})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	kek, err := keys.NewLocalProvider("test-kek", secret.FromBytes(bytes.Repeat([]byte{7}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	return &platformRig{t: t, d: d, db: db, ch: audit.NewChainer(db), kek: kek}
}

// ADR-0009 section 6, ADR-0005: the installation key is never handed out unrecorded, and its records do not
// depend on the caller committing.
func TestInstallationAuditorRecords(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()
		r := newPlatformRig(t, s, 0)
		ik, err := keys.NewInstallationKeys(r.kek, installationAudit{db: r.db, sink: r.ch})
		if err != nil {
			t.Fatal(err)
		}
		rollback := errors.New("caller rolls back")
		use := func(version uint32) error {
			return r.db.WithPlatform(ctx, "test: open the installation key", func(ctx context.Context, tx store.Tx) error {
				dek, err := ik.DEK(ctx, tx, version, "test")
				if err != nil {
					return err
				}
				dek.Destroy()
				return rollback
			})
		}
		// No chain head, so the record cannot be committed.
		if err := use(0); keys.Code(err) != keys.AuditFailed {
			t.Fatalf("DEK with a failing append = %v, want AuditFailed", err)
		}
		audittest.InsertHead(t, r.d)
		if err := use(0); !errors.Is(err, rollback) {
			t.Fatalf("DEK = %v", err)
		}
		if c, u := audittest.Events(t, r.d, audit.Kind(keys.ActionCreate)), audittest.Events(t, r.d, audit.Kind(keys.ActionUnseal)); c != 1 || u != 1 {
			t.Fatalf("after the caller rolled back: create=%d unseal=%d, want 1 and 1", c, u)
		}
		adm, err := r.d.Admin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer adm.Close(ctx)
		var envelope []byte
		if err := adm.QueryRow(ctx, `SELECT envelope FROM public.platform_audit_event WHERE kind = $1`, keys.ActionCreate).Scan(&envelope); err != nil {
			t.Fatal(err)
		}
		env, err := chain.ParseEnvelope(envelope)
		if err != nil {
			t.Fatal(err)
		}
		if env.Requester.ID != string(actorKeys) {
			t.Fatalf("key event actor = %q, want %q", env.Requester.ID, actorKeys)
		}
		if err := use(99); keys.Code(err) != keys.KeyNotFound {
			t.Fatalf("DEK(99) = %v, want KeyNotFound", err)
		}
		if u := audittest.Events(t, r.d, audit.Kind(keys.ActionUnseal)); u != 2 {
			t.Fatalf("unseal events = %d, want the failure recorded too", u)
		}
	})
}
