package migration_test

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/migrationparser/wire"
	"github.com/skenzeriq/activediq/internal/modules/migration"
	"github.com/skenzeriq/activediq/internal/modules/migration/parserhost"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

// runner is a ParserRunner that reads the plaintext it is handed, emits one record and ends as told. The
// real host and its sandbox are tested in parserhost.
type runner struct {
	end  error
	read string
	// during, when set, runs while the parse is running and its result ends the run.
	during func(context.Context) error
}

func (r *runner) Run(ctx context.Context, _ string, job wire.Job, source io.Reader, emit func(wire.Record) error) error {
	b, err := io.ReadAll(source)
	if err != nil {
		return err
	}
	r.read = job.Kind + ":" + string(b)
	if err := emit(wire.Record{Ref: "r1", Kind: "report", Name: "n", Declared: wire.DeclaredExact}); err != nil {
		return err
	}
	if r.during != nil {
		return r.during(ctx)
	}
	return r.end
}

func TestParseJob(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()
		const body = "Name\r\nPC1\r\n"
		start := func(t *testing.T, end error) (*env, *runner, string, string) {
			t.Helper()
			e := setup(t, s)
			r := &runner{end: end}
			e.svc.Parser = r
			id := e.upload(t, "ann", migration.SourceCSV, e.project(t), body).Job.ID
			return e, r, id, e.blob.objects[id].String()
		}
		parse := func(e *env, user, id, ciphertext string) ([]migration.Item, error) {
			var items []migration.Item
			err := e.svc.ParseJob(ctx, e.tid, chain(user), id, strings.NewReader(ciphertext), func(i migration.Item) error {
				items = append(items, i)
				return nil
			})
			return items, err
		}

		t.Run("the_parser_reads_the_plaintext_and_the_job_stays", func(t *testing.T) {
			e, r, id, ct := start(t, nil)
			items, err := parse(e, "ann", id, ct)
			if err != nil || len(items) != 1 || items[0].Ref != "r1" || items[0].Declared != migration.ClassExact {
				t.Fatalf("%+v %v", items, err)
			}
			if r.read != "csv:"+body || e.jobState(t, id) != "quarantined" {
				t.Fatalf("read %q, state %s", r.read, e.jobState(t, id))
			}
		})

		for _, limit := range []string{parserhost.LimitMemory, parserhost.LimitWallTime, parserhost.OutputInvalid, parserhost.ParserDied} {
			t.Run("breach_aborts_and_audits_"+limit, func(t *testing.T) {
				e, _, id, ct := start(t, &parserhost.Breach{Limit: limit})
				_, err := parse(e, "ann", id, ct)
				var b *parserhost.Breach
				if !errors.As(err, &b) || b.Limit != limit {
					t.Fatalf("err = %v", err)
				}
				if st := e.jobState(t, id); st != "cancelled" {
					t.Fatalf("state = %s", st)
				}
				if ks := e.keyState(t, id); !ks.Destroyed || ks.WrappedLen != 0 || ks.Reason != "job_end" || !ks.BlobDeleted {
					t.Fatalf("key row = %+v", ks)
				}
				ev := e.rec.last()
				if ev.Kind != migration.AuditJobAborted || !hasChange(ev, "reason", limit) {
					t.Fatalf("audit = %s %+v", ev.Kind, ev.Changes)
				}
			})
		}

		t.Run("unavailable_sandbox_leaves_the_job", func(t *testing.T) {
			e, _, id, ct := start(t, parserhost.ErrUnavailable)
			if _, err := parse(e, "ann", id, ct); !errors.Is(err, parserhost.ErrUnavailable) {
				t.Fatalf("err = %v", err)
			}
			if e.jobState(t, id) != "quarantined" || e.keyState(t, id).Destroyed {
				t.Fatal("the job was ended")
			}
			e.svc.Parser = nil
			if _, err := parse(e, "ann", id, ct); !errors.Is(err, parserhost.ErrUnavailable) {
				t.Fatalf("no host: %v", err)
			}
		})

		t.Run("denied_and_switched_off_never_reach_the_parser", func(t *testing.T) {
			e, r, id, ct := start(t, nil)
			if _, err := parse(e, "mallory", id, ct); !errors.Is(err, operation.ErrDenied) {
				t.Fatalf("denied: %v", err)
			}
			e.setImporter(t, false)
			if _, err := parse(e, "ann", id, ct); !errors.Is(err, migration.ErrImporterDisabled) {
				t.Fatalf("off: %v", err)
			}
			if r.read != "" {
				t.Fatal("the parser ran")
			}
		})

		cancelled := func(ctx context.Context) error {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(10 * time.Second):
				return errors.New("the parse was not cancelled")
			}
		}
		for name, end := range map[string]func(*env, string) error{
			"abort": func(e *env, id string) error { return e.svc.AbortJob(ctx, e.tid, chain("ann"), id) },
			"ttl_sweep": func(e *env, _ string) error {
				e.svc.Now = func() time.Time { return time.Now().Add(25 * time.Hour) }
				_, err := migration.AbortExpiredForTest(e.svc, ctx, e.tid)
				return err
			},
		} {
			t.Run("a_job_ended_by_"+name+"_cancels_its_parse", func(t *testing.T) {
				e, r, id, ct := start(t, nil)
				r.during = func(run context.Context) error {
					if err := end(e, id); err != nil {
						return err
					}
					return cancelled(run)
				}
				if _, err := parse(e, "ann", id, ct); !errors.Is(err, migration.ErrJobNotActive) {
					t.Fatalf("err = %v", err)
				}
			})
		}

		t.Run("a_job_ended_elsewhere_gives_no_result", func(t *testing.T) {
			e, r, id, ct := start(t, nil)
			r.during = func(context.Context) error {
				// The Action alone, as another node would run it: nothing cancels this parse.
				return migration.RunAbortForTest(e.svc, ctx, e.tid, chain("ann"), id, migration.AbortReasonUser)
			}
			if _, err := parse(e, "ann", id, ct); !errors.Is(err, migration.ErrJobNotActive) {
				t.Fatalf("err = %v", err)
			}
		})

		t.Run("a_caller_cannot_write_the_ttl_reason", func(t *testing.T) {
			e, _, id, _ := start(t, nil)
			if err := migration.RunAbortForTest(e.svc, ctx, e.tid, chain("ann"), id, migration.AbortReasonTTL); !errors.Is(err, migration.ErrInvalid) {
				t.Fatalf("err = %v", err)
			}
		})

		t.Run("a_caller_cannot_write_a_parser_reason", func(t *testing.T) {
			e, _, id, _ := start(t, nil)
			err := migration.RunAbortForTest(e.svc, ctx, e.tid, chain("ann"), id, parserhost.LimitMemory)
			if !errors.Is(err, migration.ErrInvalid) || e.jobState(t, id) != "quarantined" {
				t.Fatalf("err = %v, state %s", err, e.jobState(t, id))
			}
		})
	})
}
