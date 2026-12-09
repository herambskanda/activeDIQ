package migration

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/store"
)

// This file holds all the SQL of the module. Every write takes a step.Step and runs in its transaction
// (the O3 rule): only the two Actions reach it.

// insertProject adds a project and returns its ID.
func insertProject(ctx context.Context, s step.Step, tenantID, name, createdBy string) (string, error) {
	tx := s.Tx()
	if tx == nil {
		return "", errors.New("migration: no step transaction")
	}
	var id string
	err := tx.QueryRow(ctx, `INSERT INTO public.migration_projects (tenant_id, name, created_by)
		VALUES ($1::uuid, $2, $3) RETURNING project_id::text`, tenantID, name, createdBy).Scan(&id)
	if err != nil {
		return "", fmt.Errorf("migration: insert project: %w", err)
	}
	return id, nil
}

// activeCounts returns the active (quarantined or running) jobs of the tenant and of the actor.
func activeCounts(ctx context.Context, tx store.Tx, tenantID, actor string) (tenantN, userN int, err error) {
	err = tx.QueryRow(ctx, `SELECT count(*)::int, count(*) FILTER (WHERE actor = $2)::int
		FROM public.migration_jobs WHERE tenant_id = $1::uuid AND state IN ('quarantined', 'running')`,
		tenantID, actor).Scan(&tenantN, &userN)
	return
}

// projectOpen reports whether the tenant has an open project with that ID.
func projectOpen(ctx context.Context, tx store.Tx, tenantID, projectID string) (bool, error) {
	var n int
	err := tx.QueryRow(ctx, `SELECT count(*)::int FROM public.migration_projects
		WHERE tenant_id = $1::uuid AND project_id = $2::uuid AND closed_at IS NULL`, tenantID, projectID).Scan(&n)
	return n == 1, err
}

// jobRow is the stored form of a job's identity.
type jobRow struct {
	JobID, ProjectID, Actor, Kind, Build, State, LimitHit string
	SHA                                                   []byte
	Size                                                  int64
}

// insertJob adds a job. A rejected job has no SHA-256 and a limit code; any other starts quarantined and
// is counted against the quotas, re-checked here under a per-tenant advisory lock so two concurrent
// submissions cannot both pass.
func insertJob(ctx context.Context, s step.Step, tenantID string, j jobRow) error {
	tx := s.Tx()
	if tx == nil {
		return errors.New("migration: no step transaction")
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('migration.quota:' || $1, 0))`, tenantID); err != nil {
		return fmt.Errorf("migration: quota lock: %w", err)
	}
	if j.State == "rejected" {
		n, err := rejectedRecent(ctx, tx, tenantID)
		if err != nil {
			return fmt.Errorf("migration: rejected count: %w", err)
		}
		if n >= MaxRejectedPerWindow {
			return ErrRejectedBudget
		}
	} else {
		tn, un, err := activeCounts(ctx, tx, tenantID, j.Actor)
		if err != nil {
			return fmt.Errorf("migration: quota count: %w", err)
		}
		if un >= MaxActivePerUser {
			return ErrQuotaUser
		}
		if tn >= MaxActivePerTenant {
			return ErrQuotaTenant
		}
	}
	var sha, limit any
	if j.State != "rejected" {
		sha = j.SHA
	} else {
		limit = j.LimitHit
	}
	_, err := tx.Exec(ctx, `INSERT INTO public.migration_jobs
		(tenant_id, job_id, project_id, actor, source_kind, source_sha256, admp_build, size_bytes, state, limit_hit, finished_at)
		VALUES ($1::uuid, $2::uuid, $3::uuid, $4, $5, $6, $7, $8, $9, $10, CASE WHEN $9 = 'rejected' THEN now() END)`,
		tenantID, j.JobID, j.ProjectID, j.Actor, j.Kind, sha, j.Build, j.Size, j.State, limit)
	if err != nil {
		return fmt.Errorf("migration: insert job: %w", err)
	}
	return nil
}

// getJob reads one job of the transaction's tenant.
func getJob(ctx context.Context, tx store.Tx, jobID string) (jobRow, bool, error) {
	var j jobRow
	var limit *string
	err := tx.QueryRow(ctx, `SELECT job_id::text, project_id::text, actor, source_kind, source_sha256, admp_build, size_bytes, state, limit_hit
		FROM public.migration_jobs WHERE job_id = $1::uuid`, jobID).
		Scan(&j.JobID, &j.ProjectID, &j.Actor, &j.Kind, &j.SHA, &j.Build, &j.Size, &j.State, &limit)
	if store.IsNoRows(err) {
		return jobRow{}, false, nil
	}
	if limit != nil {
		j.LimitHit = *limit
	}
	return j, err == nil, err
}

// rejectedRecent counts the tenant's rejected jobs inside RejectedWindow.
func rejectedRecent(ctx context.Context, tx store.Tx, tenantID string) (int, error) {
	var n int
	err := tx.QueryRow(ctx, `SELECT count(*)::int FROM public.migration_jobs
		WHERE tenant_id = $1::uuid AND state = 'rejected' AND created_at > now() - make_interval(secs => $2::float8)`,
		tenantID, RejectedWindow.Seconds()).Scan(&n)
	return n, err
}

// tenantIDOf reads the transaction's tenant.
func tenantIDOf(ctx context.Context, tx store.Tx) (string, error) {
	var tid string
	if err := tx.QueryRow(ctx, `SELECT coalesce(current_setting('app.tenant_id', true), '')`).Scan(&tid); err != nil || tid == "" {
		return "", errors.New("migration: no tenant context")
	}
	return tid, nil
}

// importerEnabled reads the tenant's feature switch (default off: no row means off).
func importerEnabled(ctx context.Context, tx store.Tx, tenantID string) (bool, error) {
	var on bool
	err := tx.QueryRow(ctx, `SELECT importer_enabled FROM public.migration_settings WHERE tenant_id = $1::uuid`, tenantID).Scan(&on)
	if store.IsNoRows(err) {
		return false, nil
	}
	return on, err
}

// keyRow is the TTL-bearing part of a job key row.
type keyInput struct {
	Wrapped   []byte
	Version   uint32
	TTL       time.Duration
	ExpiresAt time.Time
}

// insertJobKey stores the wrapped per-job key of a job. Upload calls it in its own tenant transaction after
// the job is recorded: the key never passes through the operation kernel (spec §6.4a.6).
func insertJobKey(ctx context.Context, tx store.Tx, tenantID, jobID string, k keyInput) error {
	if _, err := tx.Exec(ctx, `INSERT INTO public.migration_job_keys (tenant_id, job_id, key_wrapped, key_version, ttl_seconds, expires_at)
		VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6)`,
		tenantID, jobID, k.Wrapped, int32(k.Version), int32(k.TTL/time.Second), k.ExpiresAt.UTC()); err != nil {
		return fmt.Errorf("migration: insert job key: %w", err)
	}
	return nil
}

// getJobKey reads the wrapped key of a job. found is false when the job has no key row (never keyed:
// a rejected job, or a job submitted without an upload). An empty wrapped key is a destroyed one.
func getJobKey(ctx context.Context, tx store.Tx, jobID string) (wrapped []byte, version uint32, expiresAt time.Time, found bool, err error) {
	var v int32
	err = tx.QueryRow(ctx, `SELECT key_wrapped, key_version, expires_at FROM public.migration_job_keys WHERE job_id = $1::uuid`, jobID).Scan(&wrapped, &v, &expiresAt)
	if store.IsNoRows(err) {
		return nil, 0, time.Time{}, false, nil
	}
	return wrapped, uint32(v), expiresAt, err == nil, err
}

// shredJobKey destroys the job's key: the wrapped key is emptied and the destruction recorded, in one
// statement that is idempotent (a key already destroyed keeps its first reason and time). A job that never
// had a key row gets one, already destroyed, so that the blob-deleted mark and the reason have a home.
func shredJobKey(ctx context.Context, tx store.Tx, tenantID, jobID, reason string, now time.Time) error {
	_, err := tx.Exec(ctx, `INSERT INTO public.migration_job_keys
		(tenant_id, job_id, key_wrapped, key_version, ttl_seconds, expires_at, destroyed_at, destroy_reason)
		VALUES ($1::uuid, $2::uuid, ''::bytea, 1, $5, $3, $3, $4)
		ON CONFLICT (tenant_id, job_id) DO UPDATE
		  SET key_wrapped = ''::bytea, destroyed_at = $3, destroy_reason = $4
		  WHERE public.migration_job_keys.destroyed_at IS NULL`,
		tenantID, jobID, now.UTC(), reason, int32(DefaultQuarantineTTL/time.Second))
	if err != nil {
		return fmt.Errorf("migration: destroy job key: %w", err)
	}
	return nil
}

// keyDestroyedFor reports whether the job's key row is destroyed for the given reason.
func keyDestroyedFor(ctx context.Context, tx store.Tx, jobID, reason string) (bool, error) {
	var n int
	err := tx.QueryRow(ctx, `SELECT count(*)::int FROM public.migration_job_keys
		WHERE job_id = $1::uuid AND destroyed_at IS NOT NULL AND destroy_reason = $2`, jobID, reason).Scan(&n)
	return n == 1, err
}

// markBlobDeleted records that the job's quarantine object is gone.
func markBlobDeleted(ctx context.Context, tx store.Tx, jobID string, now time.Time) error {
	_, err := tx.Exec(ctx, `UPDATE public.migration_job_keys SET blob_deleted_at = $2
		WHERE job_id = $1::uuid AND blob_deleted_at IS NULL`, jobID, now.UTC())
	return err
}

// orphanBlobJobs lists up to limit jobs of the tenant whose key is destroyed but whose quarantine object
// delete was never recorded: a delete that failed after the key was shredded, retried by the sweep.
func orphanBlobJobs(ctx context.Context, tx store.Tx, tenantID string, limit int) ([]string, error) {
	rows, err := tx.Query(ctx, `SELECT job_id::text FROM public.migration_job_keys
		WHERE tenant_id = $1::uuid AND destroyed_at IS NOT NULL AND blob_deleted_at IS NULL
		ORDER BY 1 LIMIT $2`, tenantID, int32(limit))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// expiredJobs lists up to limit active jobs of the tenant whose TTL has passed at now. A job with no key
// row (its upload never finished) expires DefaultQuarantineTTL after it was created.
func expiredJobs(ctx context.Context, tx store.Tx, tenantID string, now time.Time, limit int) ([]string, error) {
	rows, err := tx.Query(ctx, `SELECT j.job_id::text FROM public.migration_jobs j
		LEFT JOIN public.migration_job_keys k ON k.tenant_id = j.tenant_id AND k.job_id = j.job_id
		WHERE j.tenant_id = $1::uuid AND j.state IN ('quarantined', 'running')
		  AND coalesce(k.expires_at, j.created_at + make_interval(secs => $3::float8)) <= $2
		ORDER BY 1 LIMIT $4`, tenantID, now.UTC(), DefaultQuarantineTTL.Seconds(), int32(limit))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// abortJob moves an active job to its final `cancelled` state.
func abortJob(ctx context.Context, s step.Step, jobID string) error {
	tx := s.Tx()
	if tx == nil {
		return errors.New("migration: no step transaction")
	}
	tag, err := tx.Exec(ctx, `UPDATE public.migration_jobs SET state = 'cancelled', finished_at = now()
		WHERE job_id = $1::uuid AND state IN ('quarantined', 'running')`, jobID)
	if err != nil {
		return fmt.Errorf("migration: abort job: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return ErrJobNotActive
	}
	return nil
}
