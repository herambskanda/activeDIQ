-- 0073_jobs_job_schedules: DM-44 Schedule, stored (T-1877). Owner: internal/platform/jobs.
--
-- One row is one recurrence owned by one entity (owner_kind + owner_id: a report schedule, an automation
-- policy, a cleanup policy). The platform/jobs tick reads the rows that are due, enqueues the owner's job
-- kind with a unique key naming the occurrence and moves next_run_at on, in ONE transaction (DM-44.I2: a
-- crash between the two never fires twice; a missed run fires once).
--
--  * A tenant table: RLS with FORCE and a policy on app.tenant_id, so a tenant's transaction sees its own
--    schedules only. The tick reaches each tenant through WithTenant, never across tenants.
--  * `schedule` is the DM-44 value (recurrence, IANA zone, ...) as validated by jobs.Schedule; next_run_at
--    is UTC (X8). The owner replaces the recurrence in place: the row, its id and its history stay.
--  * Identity (id, owner, job kind) never changes after insert; the trigger says so for any writer.
--  * job_args are typed references only (the same rule as jobs.args), at most 4 KiB.

-- write-class: job_schedules system
CREATE TABLE public.job_schedules (
  tenant_id uuid NOT NULL REFERENCES public.tenants (id),
  id uuid NOT NULL,
  owner_kind text NOT NULL CHECK (owner_kind ~ '^[a-z][a-z0-9_.]{0,99}$'),
  owner_id text NOT NULL CHECK (char_length(owner_id) BETWEEN 1 AND 100),
  job_kind text NOT NULL CHECK (job_kind ~ '^[a-z][a-z0-9_.]{0,99}$'),
  job_args jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(job_args) = 'object' AND octet_length(job_args::text) <= 4096),
  schedule jsonb NOT NULL CHECK (jsonb_typeof(schedule) = 'object'),
  state text NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'paused')),
  next_run_at timestamptz NOT NULL,
  last_fired_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, owner_kind, owner_id)
);

-- The tick: active schedules in due order.
CREATE INDEX job_schedules_due ON public.job_schedules (next_run_at) WHERE state = 'active';

CREATE FUNCTION public.job_schedules_guard() RETURNS trigger
  LANGUAGE plpgsql
  SET search_path = pg_catalog
AS $fn$
BEGIN
  IF NEW.id IS DISTINCT FROM OLD.id OR NEW.owner_kind IS DISTINCT FROM OLD.owner_kind
     OR NEW.owner_id IS DISTINCT FROM OLD.owner_id OR NEW.job_kind IS DISTINCT FROM OLD.job_kind THEN
    RAISE EXCEPTION 'job_schedules: id, owner and job kind never change after insert' USING ERRCODE = 'AD403';
  END IF;
  RETURN NEW;
END
$fn$;

CREATE TRIGGER job_schedules_guard BEFORE UPDATE ON public.job_schedules
  FOR EACH ROW EXECUTE FUNCTION public.job_schedules_guard();
ALTER TABLE public.job_schedules ENABLE ALWAYS TRIGGER job_schedules_guard;

ALTER TABLE public.job_schedules ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.job_schedules FORCE ROW LEVEL SECURITY;
CREATE POLICY job_schedules_tenant ON public.job_schedules
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

COMMENT ON TABLE public.job_schedules IS 'DM-44 Schedule (tenant table, RLS): a stored recurrence and its next_run_at. Only internal/platform/jobs references it in SQL.';
