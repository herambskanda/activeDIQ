// Package audittest reads and damages the platform audit chain for the tests of other packages, which may
// not name the chain's tables themselves. It connects as the database administrator and ships in no binary.
package audittest

import (
	"context"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/audit/chain"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

// Platform is what a test can read of the platform chain.
type Platform struct {
	Heads, Keys, Checkpoints, Events int
}

// Count counts the platform chain's rows.
func Count(t testing.TB, d *storetest.Database) Platform {
	t.Helper()
	var p Platform
	scan(t, d, []any{&p.Heads, &p.Keys, &p.Checkpoints, &p.Events}, `SELECT (SELECT count(*) FROM platform_audit_head),
		(SELECT count(*) FROM platform_audit_checkpoint_key), (SELECT count(*) FROM platform_audit_checkpoint),
		(SELECT count(*) FROM platform_audit_event)`)
	return p
}

// Events counts the platform events of one kind.
func Events(t testing.TB, d *storetest.Database, kind audit.Kind) (n int) {
	t.Helper()
	scan(t, d, []any{&n}, `SELECT count(*) FROM platform_audit_event WHERE kind = $1`, string(kind))
	return n
}

// Unsigned counts the platform events of one kind that no checkpoint covers.
func Unsigned(t testing.TB, d *storetest.Database, kind audit.Kind) (n int) {
	t.Helper()
	scan(t, d, []any{&n}, `SELECT count(*) FROM platform_audit_event WHERE kind = $1
		AND seq > (SELECT coalesce(max(seq), 0) FROM platform_audit_checkpoint)`, string(kind))
	return n
}

// Envelope returns the stored envelope of the one platform event of a kind.
func Envelope(t testing.TB, d *storetest.Database, kind audit.Kind) (envelope []byte) {
	t.Helper()
	scan(t, d, []any{&envelope}, `SELECT envelope FROM public.platform_audit_event WHERE kind = $1`, kind)
	return envelope
}

func scan(t testing.TB, d *storetest.Database, dest []any, query string, args ...any) {
	t.Helper()
	ctx := context.Background()
	conn, err := d.Admin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(ctx) }()
	if err := conn.QueryRow(ctx, query, args...).Scan(dest...); err != nil {
		t.Fatalf("audittest: %v", err)
	}
}

// DropKeys deletes the checkpoint key rows, which the runtime role cannot, as a bad restore would.
func DropKeys(t testing.TB, d *storetest.Database) {
	t.Helper()
	ctx := context.Background()
	conn, err := d.Admin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(ctx) }()
	if _, err := conn.Exec(ctx, `DELETE FROM platform_audit_checkpoint_key`); err != nil {
		t.Fatalf("audittest: %v", err)
	}
}

// InsertHead writes the genesis head alone: the state InitPlatform's first step leaves.
func InsertHead(t testing.TB, d *storetest.Database) {
	t.Helper()
	ctx := context.Background()
	raw, err := chain.ParseUUID(audit.PlatformScopeID)
	if err != nil {
		t.Fatal(err)
	}
	g := chain.Genesis(raw)
	conn, err := d.Admin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(ctx) }()
	if _, err := conn.Exec(ctx, `INSERT INTO platform_audit_head (scope_id, seq, hash, at) VALUES ($1::uuid, 0, $2, now())`, audit.PlatformScopeID, g[:]); err != nil {
		t.Fatalf("audittest: %v", err)
	}
}
