-- 0072_jobs_schedules: the stored DM-44 Schedule (T-1000; domain-model DM-44; spec reports-2a §8.4, row P4).
-- Owner: internal/platform/jobs. A tenant table: RLS with FORCE and a tenant-led key.
--
-- A row is one recurrence owned by one entity (owner_ref: a kind and an opaque ID, never interpreted here)
-- plus the job the tick enqueues when it is due. next_run_at is UTC (X8). The tick advances next_run_at in
-- the same transaction that enqueues the job, so a due schedule fires once (DM-44 I2); the recurrence
-- itself is the Schedule value of T-0951, kept as an object in `recurrence`.

-- write-class: schedules system
CREATE TABLE public.schedules (
  tenant_id uuid NOT NULL REFERENCES public.tenants (id),
  id uuid NOT NULL DEFAULT gen_random_uuid(),
  -- the owning entity: a registered kind name and its identifier, an opaque typed reference
  owner_kind text NOT NULL CHECK (owner_kind ~ '^[a-z][a-z0-9_.]{0,99}$'),
  owner_id text NOT NULL CHECK (owner_id ~ '^[A-Za-z0-9._:-]{1,200}$'),
  -- the Schedule value (recurrence, time_zone and the fields of its kind)
  recurrence jsonb NOT NULL CHECK (jsonb_typeof(recurrence) = 'object' AND octet_length(recurrence::text) <= 2048),
  -- what a firing enqueues: a registered job kind with typed-reference args (tenant_id is added at enqueue)
  job_kind text NOT NULL CHECK (job_kind ~ '^[a-z][a-z0-9_.]{0,99}$'),
  job_args jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(job_args) = 'object' AND octet_length(job_args::text) <= 2048
    AND NOT (job_args ? 'tenant_id')),
  state text NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'paused')),
  next_run_at timestamptz NOT NULL,
  last_fired_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  -- one schedule per owner: the owner's schedule is replaced, not accumulated
  UNIQUE (tenant_id, owner_kind, owner_id)
);

-- the tick: due active schedules of one tenant
CREATE INDEX schedules_due ON public.schedules (tenant_id, next_run_at) WHERE state = 'active';

CREATE FUNCTION public.schedules_guard() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
  IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR NEW.id IS DISTINCT FROM OLD.id
     OR NEW.owner_kind IS DISTINCT FROM OLD.owner_kind OR NEW.owner_id IS DISTINCT FROM OLD.owner_id
     OR NEW.job_kind IS DISTINCT FROM OLD.job_kind OR NEW.job_args IS DISTINCT FROM OLD.job_args
     OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
    RAISE EXCEPTION 'schedules: what a schedule belongs to and enqueues never changes' USING ERRCODE = 'AD403';
  END IF;
  RETURN NEW;
END $$;
-- AFTER, so row security refuses a cross-tenant write first.
CREATE TRIGGER schedules_guard AFTER UPDATE ON public.schedules
  FOR EACH ROW EXECUTE FUNCTION public.schedules_guard();
ALTER TABLE public.schedules ENABLE ALWAYS TRIGGER schedules_guard;

ALTER TABLE public.schedules ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.schedules FORCE ROW LEVEL SECURITY;
CREATE POLICY schedules_tenant ON public.schedules
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

COMMENT ON TABLE public.schedules IS 'DM-44 stored schedule (tenant table, RLS): a recurrence, its owner_ref and next_run_at (UTC). The tick under the jobs.schedule lease enqueues the job and advances next_run_at in one transaction.';
