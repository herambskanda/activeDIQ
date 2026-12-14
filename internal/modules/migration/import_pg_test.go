package migration_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"strconv"
	"testing"

	"github.com/skenzeriq/activediq/internal/migrationparser/wire"
	"github.com/skenzeriq/activediq/internal/modules/migration"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

type memFiles struct{ *memSink }

func (f memFiles) Open(_ context.Context, _ tenant.ID, jobID string) (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader(f.objects[jobID].Bytes())), nil
}

// columnParser stands in for the parser process: it returns the given header as column records.
type columnParser []string

func (p columnParser) Run(_ context.Context, _ string, j wire.Job, source io.Reader, emit func(wire.Record) error) error {
	if !j.Columns {
		return errors.New("columns were not asked for")
	}
	if _, err := io.Copy(io.Discard, source); err != nil {
		return err
	}
	for i, h := range p {
		if err := emit(wire.Record{Ref: "t1c" + strconv.Itoa(i+1), Kind: wire.KindColumn, Name: h, Declared: wire.DeclaredNotSupported}); err != nil {
			return err
		}
	}
	return nil
}

func TestImportCSV(t *testing.T) {
	storetest.EachVersion(t, testImportCSV)
}

func testImportCSV(t *testing.T, s *storetest.Server) {
	e := setup(t, s)
	ctx := context.Background()
	header := fixtureHeader(t)
	e.svc.Files, e.svc.Parser = memFiles{e.blob}, columnParser(header)
	file, err := os.ReadFile("testdata/admp-users/users.csv")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.ImportCSV(ctx, e.tid, chain("ann"), bytes.NewReader(file)); !errors.Is(err, migration.ErrImporterDisabled) {
		t.Fatalf("no sweep seeded: %v", err)
	}
	migration.MarkSweptForTest(e.svc, e.tid)
	// Twice: the first import ends its job, so the per-user quota is free again.
	for range 2 {
		res, err := e.svc.ImportCSV(ctx, e.tid, chain("ann"), bytes.NewReader(file))
		if err != nil {
			t.Fatal(err)
		}
		if res.Outcome.Items != len(header) || res.Outcome.Proposals != 0 || e.jobState(t, res.JobID) != "cancelled" {
			t.Fatalf("%+v, state %s", res.Outcome, e.jobState(t, res.JobID))
		}
		first, err := e.svc.ListFidelity(ctx, e.tid, chain("ann"), res.JobID, -1, 5)
		if err != nil {
			t.Fatal(err)
		}
		rest, err := e.svc.ListFidelity(ctx, e.tid, chain("ann"), res.JobID, first.Rows[4].Seq, 1000)
		if err != nil {
			t.Fatal(err)
		}
		if len(first.Rows) != 5 || !first.More || len(rest.Rows) != len(header)-5 || rest.More {
			t.Fatalf("pages %d/%v, %d/%v", len(first.Rows), first.More, len(rest.Rows), rest.More)
		}
	}
	e.svc.Parser = columnParser{"Testy", "McExample"}
	if _, err := e.svc.ImportCSV(ctx, e.tid, chain("ann"), bytes.NewReader(file)); !errors.Is(err, migration.ErrNotUserCSV) {
		t.Fatalf("headerless file: %v", err)
	}
	var sc *migration.SecretColumnError
	if _, err := e.svc.ImportCSV(ctx, e.tid, chain("ann"), bytes.NewReader([]byte("givenName,sn,password\na,b,c\n"))); !errors.As(err, &sc) {
		t.Fatalf("password column: %v", err)
	}
	e.setImporter(t, false)
	if _, err := e.svc.ImportCSV(ctx, e.tid, chain("ann"), bytes.NewReader(file)); !errors.Is(err, migration.ErrImporterDisabled) {
		t.Fatalf("switch off: %v", err)
	}
}
