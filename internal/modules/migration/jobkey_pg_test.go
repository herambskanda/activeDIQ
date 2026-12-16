package migration_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/modules/migration"
	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
	"github.com/skenzeriq/activediq/internal/platform/rbac/rbactest"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant/tenanttest"
)

const canary = "CANARY-Zx9-laps-p4ssw0rd"

var sweeper = authority.Chain{Requester: authority.Principal{ID: "ttl-sweeper", Kind: authority.System}}

type keyState struct {
	Found, Destroyed, BlobDeleted bool
	WrappedLen                    int
	Reason                        string
}

func (e *env) keyState(t *testing.T, jobID string) keyState {
	t.Helper()
	var ks keyState
	err := e.db.WithTenant(context.Background(), e.tid, func(ctx context.Context, tx store.Tx) error {
		var reason *string
		err := tx.QueryRow(ctx, `SELECT octet_length(key_wrapped), destroyed_at IS NOT NULL, destroy_reason, blob_deleted_at IS NOT NULL
			FROM public.migration_job_keys WHERE job_id = $1::uuid`, jobID).Scan(&ks.WrappedLen, &ks.Destroyed, &reason, &ks.BlobDeleted)
		if store.IsNoRows(err) {
			return nil
		}
		ks.Found = err == nil
		if reason != nil {
			ks.Reason = *reason
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return ks
}

func (e *env) jobState(t *testing.T, jobID string) string {
	t.Helper()
	var st string
	err := e.db.WithTenant(context.Background(), e.tid, func(ctx context.Context, tx store.Tx) error {
		return tx.QueryRow(ctx, `SELECT state FROM public.migration_jobs WHERE job_id = $1::uuid`, jobID).Scan(&st)
	})
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func (e *env) upload(t *testing.T, user string, kind migration.SourceKind, project string, body string) migration.UploadResult {
	t.Helper()
	res, err := e.svc.Upload(context.Background(), e.tid, chain(user), e.blob, migration.UploadInput{
		ProjectID: project, SourceKind: kind, ADMPBuild: "125.3.1", DeclaredSize: -1, Body: strings.NewReader(body)})
	if err != nil {
		t.Fatalf("upload %s: %v", kind, err)
	}
	return res
}

func (e *env) auditKinds() []audit.Kind {
	var out []audit.Kind
	for _, ev := range e.rec.evs {
		out = append(out, ev.Kind)
	}
	return out
}

func TestJobKey(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()

		// AC-15: whatever the route, a job's end destroys its key and deletes its object, so a retained copy
		// of the ciphertext cannot be read.
		for _, route := range []struct {
			kind migration.SourceKind
			body string
		}{
			{migration.SourceCSV, "Name,Notes\r\nPC1,hello\r\n"},
			{migration.SourceHTML, "<table><tr><th>Name</th></tr><tr><td>PC1</td></tr></table>"},
			{migration.SourceXLSX, "PK\x03\x04" + strings.Repeat("x", 100)},
		} {
			t.Run("quarantine_key_destroyed_at_job_end_"+string(route.kind), func(t *testing.T) {
				e := setup(t, s)
				p := e.project(t)
				res := e.upload(t, "ann", route.kind, p, route.body)
				id := res.Job.ID
				ct := bytes.Clone(e.blob.objects[id].Bytes()) // a retained copy, as a backup would hold
				if len(ct) == 0 || bytes.Contains(ct, []byte(route.body[:8])) {
					t.Fatalf("object is empty or holds plaintext (%d bytes)", len(ct))
				}
				if ks := e.keyState(t, id); !ks.Found || ks.Destroyed || ks.WrappedLen == 0 {
					t.Fatalf("key row before the end = %+v", ks)
				}
				rc, err := e.svc.OpenQuarantine(ctx, e.tid, id, bytes.NewReader(ct))
				if err != nil {
					t.Fatal(err)
				}
				got, err := io.ReadAll(rc)
				_ = rc.Close()
				if err != nil || string(got) != route.body {
					t.Fatalf("decrypted = %q err=%v", got, err)
				}

				if err := e.svc.AbortJob(ctx, e.tid, chain("ann"), id); err != nil {
					t.Fatal(err)
				}
				if st := e.jobState(t, id); st != "cancelled" {
					t.Fatalf("state = %s", st)
				}
				if ks := e.keyState(t, id); !ks.Destroyed || ks.WrappedLen != 0 || ks.Reason != "user" || !ks.BlobDeleted {
					t.Fatalf("key row after the end = %+v", ks)
				}
				if _, ok := e.blob.objects[id]; ok {
					t.Fatal("the quarantine object still exists")
				}
				if _, err := e.svc.OpenQuarantine(ctx, e.tid, id, bytes.NewReader(ct)); !errors.Is(err, migration.ErrJobKeyDestroyed) {
					t.Fatalf("open after the end: err = %v, want ErrJobKeyDestroyed", err)
				}
				if last := e.rec.last(); last.Kind != migration.AuditJobAborted {
					t.Fatalf("last audit event = %s", last.Kind)
				}
				// The end is final: a second abort is refused and nothing changes.
				if err := e.svc.AbortJob(ctx, e.tid, chain("ann"), id); !errors.Is(err, migration.ErrJobNotActive) {
					t.Fatalf("second abort: %v", err)
				}
			})
		}

		// AC-15a: the header check runs before the first blob byte.
		t.Run("laps_column_export_aborts_before_persist", func(t *testing.T) {
			e := setup(t, s)
			p := e.project(t)
			before := len(e.rec.evs)
			for _, c := range []struct {
				kind migration.SourceKind
				body string
				col  string
			}{
				{migration.SourceCSV, "Computer Name,LAPS Password\r\nPC1," + canary + "\r\n", "LAPS Password"},
				{migration.SourceHTML, "<table><tr><th>Name</th><th>Recovery Password</th></tr><tr><td>" + canary + "</td></tr>", "Recovery Password"},
			} {
				src := &countingReader{r: strings.NewReader(c.body)}
				_, err := e.svc.Upload(ctx, e.tid, chain("ann"), e.blob, migration.UploadInput{
					ProjectID: p, SourceKind: c.kind, ADMPBuild: "1", DeclaredSize: -1, Body: src})
				var sc *migration.SecretColumnError
				if !errors.Is(err, migration.ErrSecretColumn) || !errors.As(err, &sc) || sc.Column != c.col {
					t.Fatalf("%s: err = %v", c.kind, err)
				}
				if strings.Contains(err.Error(), canary) {
					t.Fatalf("%s: the refusal carries a value of the file", c.kind)
				}
			}
			if e.blob.begun != 0 || len(e.blob.objects) != 0 {
				t.Fatalf("a quarantine object was opened: %+v", e.blob)
			}
			// A refusal is audited and budgeted (security review C4): one rejected job and one event per
			// refused file, no key row, no object, and not a byte of the file in the event.
			if n := e.count(t, "migration_jobs"); n != 2 {
				t.Fatalf("jobs = %d, want the 2 refusals", n)
			}
			if n := e.countWhere(t, "migration_jobs", "state = 'rejected' AND limit_hit = 'secret_column'"); n != 2 {
				t.Fatalf("rejected secret_column jobs = %d", n)
			}
			if n := e.count(t, "migration_job_keys"); n != 0 {
				t.Fatalf("key rows = %d", n)
			}
			if len(e.rec.evs) != before+2 {
				t.Fatalf("audit grew %d -> %d, want one event per refusal", before, len(e.rec.evs))
			}
			for i, label := range []string{"laps password", "recovery password"} {
				ev := e.rec.evs[before+i]
				if ev.Kind != migration.AuditJobSubmitted || !hasChange(ev, "secret_column", label) || !hasChange(ev, "limit_hit", "secret_column") {
					t.Fatalf("event %d = %s %+v", i, ev.Kind, ev.Changes)
				}
				raw, _ := json.Marshal(ev)
				if bytes.Contains(raw, []byte(canary)) {
					t.Fatalf("event %d carries a value of the file", i)
				}
			}
		})

		// The refusals count against the rejected-upload budget: past it Upload is refused before a byte is read.
		t.Run("secret_column_refusals_spend_the_rejected_budget", func(t *testing.T) {
			e := setup(t, s)
			p := e.project(t)
			up := func(src io.Reader) error {
				_, err := e.svc.Upload(ctx, e.tid, chain("ann"), e.blob, migration.UploadInput{
					ProjectID: p, SourceKind: migration.SourceCSV, ADMPBuild: "1", DeclaredSize: -1, Body: src})
				return err
			}
			for i := 0; i < migration.MaxRejectedPerWindow; i++ {
				if err := up(strings.NewReader("Name,Password\r\nPC1," + canary + "\r\n")); !errors.Is(err, migration.ErrSecretColumn) {
					t.Fatalf("refusal %d: %v", i, err)
				}
			}
			src := &countingReader{r: strings.NewReader("Name\r\nPC1\r\n")}
			if err := up(src); !errors.Is(err, migration.ErrRejectedBudget) || src.n != 0 {
				t.Fatalf("after the budget: err = %v read = %d", err, src.n)
			}
		})

		// AC-15a, XLSX half: the header cannot be read here, so the only copy is the encrypted object, and
		// it is gone with the job.
		t.Run("laps_canary_gone_after_job", func(t *testing.T) {
			e := setup(t, s)
			p := e.project(t)
			res := e.upload(t, "ann", migration.SourceXLSX, p, "PK\x03\x04"+canary)
			ct := bytes.Clone(e.blob.objects[res.Job.ID].Bytes())
			if bytes.Contains(ct, []byte(canary)) {
				t.Fatal("the canary is in the stored object in clear")
			}
			if err := e.svc.AbortJob(ctx, e.tid, chain("ann"), res.Job.ID); err != nil {
				t.Fatal(err)
			}
			if _, ok := e.blob.objects[res.Job.ID]; ok {
				t.Fatal("object survived the job")
			}
			if _, err := e.svc.OpenQuarantine(ctx, e.tid, res.Job.ID, bytes.NewReader(ct)); !errors.Is(err, migration.ErrJobKeyDestroyed) {
				t.Fatalf("err = %v", err)
			}
			for _, ev := range e.rec.evs {
				if strings.Contains(strings.ToLower(ev.Reason), "canary") {
					t.Fatal("canary in an audit event")
				}
			}
		})

		// AC-15b.
		t.Run("quarantine_ttl_shreds_upload", func(t *testing.T) {
			e := setup(t, s)
			t0 := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
			now := t0
			e.svc.Now = func() time.Time { return now }
			e.svc.QuarantineTTL = 60 * time.Second
			p := e.project(t)
			res := e.upload(t, "ann", migration.SourceCSV, p, "Name\r\nPC1\r\n")
			id := res.Job.ID
			ct := bytes.Clone(e.blob.objects[id].Bytes())

			now = t0.Add(59 * time.Second)
			if n, err := migration.AbortExpiredForTest(e.svc, ctx, e.tid); err != nil || n != 0 {
				t.Fatalf("early sweep: %d %v", n, err)
			}
			if st := e.jobState(t, id); st != "quarantined" {
				t.Fatalf("state before the TTL = %s", st)
			}

			now = t0.Add(61 * time.Second)
			if n, err := migration.AbortExpiredForTest(e.svc, ctx, e.tid); err != nil || n != 1 {
				t.Fatalf("sweep: %d %v", n, err)
			}
			if st := e.jobState(t, id); st != "cancelled" {
				t.Fatalf("state = %s", st)
			}
			if ks := e.keyState(t, id); !ks.Destroyed || ks.WrappedLen != 0 || ks.Reason != "ttl" || !ks.BlobDeleted {
				t.Fatalf("key row = %+v", ks)
			}
			if _, ok := e.blob.objects[id]; ok {
				t.Fatal("object survived the TTL")
			}
			if _, err := e.svc.OpenQuarantine(ctx, e.tid, id, bytes.NewReader(ct)); !errors.Is(err, migration.ErrJobKeyDestroyed) {
				t.Fatalf("open after the TTL: %v", err)
			}
			ev := e.rec.last()
			if ev.Kind != migration.AuditJobAborted || !hasChange(ev, "reason", "ttl") {
				t.Fatalf("audit = %s %+v, want migration.job.aborted reason=ttl", ev.Kind, ev.Changes)
			}
			// The slot is free again and the sweep is idempotent.
			if n, err := migration.AbortExpiredForTest(e.svc, ctx, e.tid); err != nil || n != 0 {
				t.Fatalf("second sweep: %d %v", n, err)
			}
			e.upload(t, "ann", migration.SourceCSV, p, "Name\r\nPC2\r\n")
		})

		// The sweep under the production authorizer, which refuses every chain that is not a human's: the
		// expiry does not go through it, while the abort Action as the system still does and is refused.
		t.Run("quarantine_ttl_sweep_under_the_production_authorizer", func(t *testing.T) {
			e := setup(t, s)
			t0 := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
			now := t0
			e.svc.Now = func() time.Time { return now }
			e.svc.QuarantineTTL = time.Minute
			p := e.project(t)
			id := e.upload(t, "ann", migration.SourceCSV, p, "Name\r\nPC1\r\n").Job.ID
			prod, err := rbac.New(noAssignments{}, rbac.WithAccountStatus(rbactest.ActiveAccounts{}))
			if err != nil {
				t.Fatal(err)
			}
			e.svc.Authz = prod
			system := authority.Chain{Requester: authority.Principal{ID: "migration-ttl-sweep", Kind: authority.System}}
			if err := prod.Authorize(authority.WithTenant(ctx, e.tid.String()), system, migration.PermImport,
				authority.TargetRef{GUID: id, Class: migration.TargetClassJob}, authority.Facts{Exists: true}); !errors.Is(err, rbac.ErrDenied) {
				t.Fatalf("the production authorizer on a system chain: %v", err)
			}
			now = t0.Add(time.Hour)
			if n, err := migration.AbortExpiredForTest(e.svc, ctx, e.tid); err != nil || n != 1 {
				t.Fatalf("sweep: %d %v", n, err)
			}
			if st := e.jobState(t, id); st != "cancelled" {
				t.Fatalf("state = %s", st)
			}
			ev := e.rec.last()
			if ev.Actor.Requester != system.Requester || ev.Reason != "ttl" || ev.Target.GUID != id {
				t.Fatalf("audit = %+v", ev)
			}
		})

		// End, shred and audit are one transaction: an audit trail that refuses leaves the job and its key.
		t.Run("quarantine_ttl_end_is_one_transaction", func(t *testing.T) {
			e := setup(t, s)
			p := e.project(t)
			id := e.upload(t, "ann", migration.SourceCSV, p, "Name\r\nPC1\r\n").Job.ID
			e.svc.Now = func() time.Time { return time.Now().Add(25 * time.Hour) }
			e.svc.Audit = refusingAudit{}
			if n, err := migration.AbortExpiredForTest(e.svc, ctx, e.tid); !errors.Is(err, errAuditRefused) || n != 0 {
				t.Fatalf("sweep: %d %v", n, err)
			}
			if st := e.jobState(t, id); st != "quarantined" {
				t.Fatalf("state = %s", st)
			}
			if ks := e.keyState(t, id); ks.Destroyed || ks.WrappedLen == 0 {
				t.Fatalf("key row = %+v", ks)
			}
			if _, ok := e.blob.objects[id]; !ok {
				t.Fatal("object deleted for a job that did not end")
			}
		})

		// A job whose upload never reached its key row (a crash between the stream and the record) expires on
		// the default TTL, counted from its creation.
		t.Run("quarantine_ttl_keyless_job_expires_on_default", func(t *testing.T) {
			e := setup(t, s)
			p := e.project(t)
			j, err := e.svc.SubmitJob(ctx, e.tid, chain("ann"), in(p, 1))
			if err != nil {
				t.Fatal(err)
			}
			e.svc.Now = func() time.Time { return time.Now().Add(migration.DefaultQuarantineTTL - time.Minute) }
			if n, err := migration.AbortExpiredForTest(e.svc, ctx, e.tid); err != nil || n != 0 {
				t.Fatalf("before: %d %v", n, err)
			}
			e.svc.Now = func() time.Time { return time.Now().Add(migration.DefaultQuarantineTTL + time.Minute) }
			if n, err := migration.AbortExpiredForTest(e.svc, ctx, e.tid); err != nil || n != 1 {
				t.Fatalf("after: %d %v", n, err)
			}
			if st := e.jobState(t, j.ID); st != "cancelled" {
				t.Fatalf("state = %s", st)
			}
		})

		// AC-15b, down only. The service refuses 25 h at start and at Upload; the database refuses it too.
		t.Run("quarantine_ttl_configurable_down_only", func(t *testing.T) {
			e := setup(t, s)
			p := e.project(t)
			e.svc.QuarantineTTL = 25 * time.Hour
			if err := e.svc.Validate(); !errors.Is(err, migration.ErrTTLAboveDefault) {
				t.Fatalf("Validate: %v", err)
			}
			src := &endless{}
			_, err := e.svc.Upload(ctx, e.tid, chain("ann"), e.blob, migration.UploadInput{ProjectID: p, SourceKind: migration.SourceCSV, ADMPBuild: "1", DeclaredSize: -1, Body: src})
			if !errors.Is(err, migration.ErrTTLAboveDefault) || src.n != 0 || e.blob.begun != 0 {
				t.Fatalf("upload with a TTL above the default: %v read=%d begun=%d", err, src.n, e.blob.begun)
			}
			e.svc.QuarantineTTL = 90 * time.Second
			id := e.upload(t, "ann", migration.SourceCSV, p, "Name\r\nPC1\r\n").Job.ID

			try := func(name, sql string) {
				t.Helper()
				err := e.db.WithTenant(ctx, e.tid, func(ctx context.Context, tx store.Tx) error {
					_, err := tx.Exec(ctx, sql, id)
					return err
				})
				if err == nil {
					t.Errorf("%s: the database accepted it", name)
				}
			}
			try("raise ttl_seconds", `UPDATE public.migration_job_keys SET ttl_seconds = ttl_seconds + 1 WHERE job_id = $1::uuid`)
			try("push expiry out", `UPDATE public.migration_job_keys SET expires_at = expires_at + interval '1 second' WHERE job_id = $1::uuid`)
			try("ttl above 24 h", `UPDATE public.migration_job_keys SET ttl_seconds = 86401 WHERE job_id = $1::uuid`)
			try("replace the key", `UPDATE public.migration_job_keys SET key_wrapped = '\x0102'::bytea WHERE job_id = $1::uuid`)
			// Lowering is allowed.
			if err := e.db.WithTenant(ctx, e.tid, func(ctx context.Context, tx store.Tx) error {
				_, err := tx.Exec(ctx, `UPDATE public.migration_job_keys SET ttl_seconds = 30, expires_at = expires_at - interval '60 seconds' WHERE job_id = $1::uuid`, id)
				return err
			}); err != nil {
				t.Fatalf("lowering the TTL: %v", err)
			}
		})

		t.Run("destroyed_key_does_not_come_back", func(t *testing.T) {
			e := setup(t, s)
			p := e.project(t)
			id := e.upload(t, "ann", migration.SourceCSV, p, "Name\r\nPC1\r\n").Job.ID
			if err := e.svc.AbortJob(ctx, e.tid, chain("ann"), id); err != nil {
				t.Fatal(err)
			}
			err := e.db.WithTenant(ctx, e.tid, func(ctx context.Context, tx store.Tx) error {
				_, err := tx.Exec(ctx, `UPDATE public.migration_job_keys SET key_wrapped = '\x0102'::bytea, destroyed_at = NULL, destroy_reason = NULL WHERE job_id = $1::uuid`, id)
				return err
			})
			if err == nil {
				t.Fatal("the database let a destroyed key be restored")
			}
		})

		t.Run("importer_switch_off_refuses_upload", func(t *testing.T) {
			e := setup(t, s)
			p := e.project(t)
			try := func(label string) {
				t.Helper()
				src, before := &endless{}, len(e.rec.evs)
				_, err := e.svc.Upload(ctx, e.tid, chain("ann"), e.blob, migration.UploadInput{ProjectID: p, SourceKind: migration.SourceCSV, ADMPBuild: "1", DeclaredSize: -1, Body: src})
				if !errors.Is(err, migration.ErrImporterDisabled) || src.n != 0 || e.blob.begun != 0 || len(e.rec.evs) != before {
					t.Fatalf("%s: err=%v read=%d begun=%d", label, err, src.n, e.blob.begun)
				}
			}
			e.setImporter(t, false)
			try("switch off")
			c, err := e.d.OwnerForTenant(ctx, e.tid.String())
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close(ctx)
			if _, err := c.Exec(ctx, `DELETE FROM public.migration_settings`); err != nil {
				t.Fatal(err)
			}
			try("no settings row")
			// The runtime role cannot turn it on itself.
			err = e.db.WithTenant(ctx, e.tid, func(ctx context.Context, tx store.Tx) error {
				_, err := tx.Exec(ctx, `INSERT INTO public.migration_settings (tenant_id, importer_enabled) VALUES ($1::uuid, true)`, e.tid.String())
				return err
			})
			if err == nil {
				t.Fatal("the runtime role wrote the importer switch")
			}
			// A caller without migration.import learns nothing about the switch.
			_, err = e.svc.Upload(ctx, e.tid, chain("mallory"), e.blob, migration.UploadInput{ProjectID: p, SourceKind: migration.SourceCSV, ADMPBuild: "1", DeclaredSize: -1, Body: &endless{}})
			if !errors.Is(err, operation.ErrDenied) {
				t.Fatalf("unauthorised caller: %v", err)
			}
		})

		t.Run("job_key_tenancy", func(t *testing.T) {
			e := setup(t, s)
			p := e.project(t)
			id := e.upload(t, "ann", migration.SourceCSV, p, "Name\r\nPC1\r\n").Job.ID
			ct := bytes.Clone(e.blob.objects[id].Bytes())

			other := tenanttest.Seed(t, e.d.ExecOwner, "B")
			for _, q := range []string{
				`SELECT count(*)::int FROM public.migration_job_keys`,
				`SELECT count(*)::int FROM public.migration_settings`,
			} {
				var n int
				if err := e.db.WithTenant(ctx, other, func(ctx context.Context, tx store.Tx) error {
					return tx.QueryRow(ctx, q).Scan(&n)
				}); err != nil || n != 0 {
					t.Fatalf("tenant B sees %d rows of %q (err %v)", n, q, err)
				}
				// And an unscoped session, with no tenant set, sees none at all.
				c, err := e.d.App(ctx)
				if err != nil {
					t.Fatal(err)
				}
				if err := c.QueryRow(ctx, q).Scan(&n); err != nil || n != 0 {
					t.Fatalf("an unscoped query returned %d rows of %q (err %v)", n, q, err)
				}
				c.Close(ctx)
			}
			// B can neither read nor end A's job.
			if _, err := e.svc.OpenQuarantine(ctx, other, id, bytes.NewReader(ct)); !errors.Is(err, migration.ErrNoSuchJob) {
				t.Fatalf("tenant B opened A's object: %v", err)
			}
			if err := e.svc.AbortJob(ctx, other, chain("ann"), id); !errors.Is(err, migration.ErrNoSuchJob) {
				t.Fatalf("tenant B aborted A's job: %v", err)
			}
			if st := e.jobState(t, id); st != "quarantined" {
				t.Fatalf("A's job = %s", st)
			}
		})

		// The importer is off while the composition root has not scheduled the TTL sweep or admitted the parser,
		// even with the tenant's switch row on (security review C2: fail closed).
		t.Run("importer_refuses_without_ttl_sweep_or_admitted_parser", func(t *testing.T) {
			e := setup(t, s)
			p := e.project(t)
			for _, off := range []*bool{&e.svc.SweepScheduled, &e.svc.ParserAdmitted} {
				*off = false
				src := &countingReader{r: strings.NewReader("Name\r\nPC1\r\n")}
				_, err := e.svc.Upload(ctx, e.tid, chain("ann"), e.blob, migration.UploadInput{ProjectID: p, SourceKind: migration.SourceCSV, ADMPBuild: "1", DeclaredSize: -1, Body: src})
				if !errors.Is(err, migration.ErrImporterDisabled) || src.n != 0 || e.blob.begun != 0 ||
					e.count(t, "migration_jobs") != 0 || e.count(t, "migration_job_keys") != 0 {
					t.Fatalf("err=%v read=%d begun=%d", err, src.n, e.blob.begun)
				}
				*off = true
			}
			e.upload(t, "ann", migration.SourceCSV, p, "Name\r\nPC1\r\n") // the same switch row now admits it
		})

		// The TTL holds from its instant, not from the next sweep (security review m1).
		t.Run("open_quarantine_refuses_an_expired_key", func(t *testing.T) {
			e := setup(t, s)
			t0 := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
			now := t0
			e.svc.Now = func() time.Time { return now }
			e.svc.QuarantineTTL = 60 * time.Second
			p := e.project(t)
			id := e.upload(t, "ann", migration.SourceCSV, p, "Name\r\nPC1\r\n").Job.ID
			ct := bytes.Clone(e.blob.objects[id].Bytes())
			now = t0.Add(59 * time.Second)
			rc, err := e.svc.OpenQuarantine(ctx, e.tid, id, bytes.NewReader(ct))
			if err != nil {
				t.Fatalf("open before the TTL: %v", err)
			}
			_ = rc.Close()
			now = t0.Add(61 * time.Second) // no sweep has run
			if _, err := e.svc.OpenQuarantine(ctx, e.tid, id, bytes.NewReader(ct)); !errors.Is(err, migration.ErrJobExpired) {
				t.Fatalf("open after the TTL, before the sweep: %v", err)
			}
		})

		// An object whose delete failed after the key was shredded is retried by the sweep (review 4).
		t.Run("sweep_retries_an_orphaned_object_delete", func(t *testing.T) {
			e := setup(t, s)
			p := e.project(t)
			id := e.upload(t, "ann", migration.SourceCSV, p, "Name\r\nPC1\r\n").Job.ID
			e.blob.failDelete = true
			if err := e.svc.AbortJob(ctx, e.tid, chain("ann"), id); err == nil {
				t.Fatal("the abort hid the failed delete")
			}
			if ks := e.keyState(t, id); !ks.Destroyed || ks.BlobDeleted {
				t.Fatalf("key row = %+v, want destroyed and the object still marked present", ks)
			}
			if st := e.jobState(t, id); st != "cancelled" {
				t.Fatalf("state = %s", st)
			}
			e.blob.failDelete = false
			if n, err := migration.AbortExpiredForTest(e.svc, ctx, e.tid); err != nil || n != 0 {
				t.Fatalf("sweep: %d %v", n, err)
			}
			if _, ok := e.blob.objects[id]; ok {
				t.Fatal("the sweep did not delete the orphaned object")
			}
			if ks := e.keyState(t, id); !ks.BlobDeleted {
				t.Fatalf("key row = %+v", ks)
			}
		})

		// AC-15 (security review C1): the wrapped key lives in migration_job_keys only. It is in no kernel
		// table, audit event, job row or log line, before the job ends or after.
		t.Run("job_key_never_in_kernel_audit_or_logs", func(t *testing.T) {
			var logs bytes.Buffer
			prev := slog.Default()
			slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
			t.Cleanup(func() { slog.SetDefault(prev) })

			e := setup(t, s)
			p := e.project(t)
			id := e.upload(t, "ann", migration.SourceCSV, p, "Name\r\nPC1\r\n").Job.ID
			wrapped := e.wrappedKey(t, id)
			if len(wrapped) == 0 {
				t.Fatal("no wrapped key stored")
			}
			e.assertKeyAbsent(t, wrapped, &logs)
			if err := e.svc.AbortJob(ctx, e.tid, chain("ann"), id); err != nil {
				t.Fatal(err)
			}
			if got := e.wrappedKey(t, id); len(got) != 0 {
				t.Fatalf("wrapped key after the end: %d bytes", len(got))
			}
			e.assertKeyAbsent(t, wrapped, &logs)
		})

		t.Run("upload_without_a_key_source_is_refused", func(t *testing.T) {
			e := setup(t, s)
			p := e.project(t)
			e.svc.Keys = nil
			_, err := e.svc.Upload(ctx, e.tid, chain("ann"), e.blob, migration.UploadInput{ProjectID: p, SourceKind: migration.SourceCSV, ADMPBuild: "1", DeclaredSize: -1, Body: strings.NewReader("Name\r\n")})
			if !errors.Is(err, migration.ErrInvalid) || e.blob.begun != 0 {
				t.Fatalf("err=%v begun=%d", err, e.blob.begun)
			}
		})
	})
}

func hasChange(ev audit.Event, attr, after string) bool {
	for _, c := range ev.Changes {
		if c.Attribute == attr && len(c.After) == 1 && c.After[0] == after {
			return true
		}
	}
	return false
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// countWhere counts a table's rows under a fixed predicate (test constants only).
func (e *env) countWhere(t *testing.T, table, where string) int {
	t.Helper()
	var n int
	err := e.db.WithTenant(context.Background(), e.tid, func(ctx context.Context, tx store.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*)::int FROM public.`+table+` WHERE `+where).Scan(&n) // test constants
	})
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// wrappedKey reads a job's stored wrapped key with the owner role.
func (e *env) wrappedKey(t *testing.T, jobID string) []byte {
	t.Helper()
	ctx := context.Background()
	c, err := e.d.OwnerForTenant(ctx, e.tid.String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(ctx)
	var w []byte
	if err := c.QueryRow(ctx, `SELECT key_wrapped FROM public.migration_job_keys WHERE job_id = $1::uuid`, jobID).Scan(&w); err != nil {
		t.Fatal(err)
	}
	return w
}

// assertKeyAbsent fails if the wrapped key, in raw, hex or base64 form, is in any table the operation
// kernel, the audit trail or the module writes (other than migration_job_keys), in a recorded event, or in
// the captured log.
func (e *env) assertKeyAbsent(t *testing.T, wrapped []byte, logs *bytes.Buffer) {
	t.Helper()
	ctx := context.Background()
	needles := []string{hex.EncodeToString(wrapped), base64.StdEncoding.EncodeToString(wrapped),
		base64.URLEncoding.EncodeToString(wrapped), base64.RawStdEncoding.EncodeToString(wrapped), base64.RawURLEncoding.EncodeToString(wrapped)}
	c, err := e.d.OwnerForTenant(ctx, e.tid.String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(ctx)
	queries := []string{
		`SELECT count(*)::int FROM public.operations x WHERE position($1::bytea IN coalesce(x.input, ''::bytea)) > 0 OR strpos(to_jsonb(x)::text, $2::text) > 0 AND $1::bytea IS NOT NULL`,
		`SELECT count(*)::int FROM public.operation_steps x WHERE strpos(to_jsonb(x)::text, $2::text) > 0 AND $1::bytea IS NOT NULL`,
		`SELECT count(*)::int FROM public.operation_items x WHERE strpos(to_jsonb(x)::text, $2::text) > 0 AND $1::bytea IS NOT NULL`,
		`SELECT count(*)::int FROM public.audit_event x WHERE strpos(to_jsonb(x)::text, $2::text) > 0 AND $1::bytea IS NOT NULL`,
		`SELECT count(*)::int FROM public.migration_jobs x WHERE strpos(to_jsonb(x)::text, $2::text) > 0 AND $1::bytea IS NOT NULL`,
		`SELECT count(*)::int FROM public.migration_projects x WHERE strpos(to_jsonb(x)::text, $2::text) > 0 AND $1::bytea IS NOT NULL`,
		`SELECT count(*)::int FROM public.operation_secrets x WHERE $1::bytea IS NOT NULL AND $2::text <> ''`, // a row count: no job key is ever a secret input
	}
	for _, q := range queries {
		for _, needle := range needles {
			var n int
			if err := c.QueryRow(ctx, q, wrapped, needle).Scan(&n); err != nil {
				t.Fatalf("%s: %v", q, err)
			}
			if n != 0 {
				t.Errorf("the wrapped key is in %q (%d rows)", q, n)
			}
		}
	}
	e.rec.mu.Lock()
	defer e.rec.mu.Unlock()
	for i, ev := range e.rec.evs {
		raw, _ := json.Marshal(ev)
		for _, needle := range needles {
			if bytes.Contains(raw, []byte(needle)) || bytes.Contains(raw, wrapped) {
				t.Errorf("the wrapped key is in recorded event %d", i)
			}
		}
	}
	for _, needle := range needles {
		if strings.Contains(logs.String(), needle) {
			t.Errorf("the wrapped key is in the log")
		}
	}
}

// noAssignments is an rbac source nothing is read from: a non-human chain is refused before any read.
type noAssignments struct{ rbac.Source }

var errAuditRefused = errors.New("audit refused")

type refusingAudit struct{}

func (refusingAudit) Append(context.Context, store.Tx, audit.Event) error { return errAuditRefused }
