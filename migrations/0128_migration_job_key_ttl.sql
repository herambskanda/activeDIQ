-- 0128_migration_job_key_ttl: the importer feature switch, the per-job quarantine key and the job TTL
-- (M2c-F5 S1; spec e2-11 §2a items 2-4, §6.4a.6, AC-15, AC-15a, AC-15b; DM-91, DM-95). Owner:
-- internal/modules/migration. Two tenant tables with forced RLS.
--
--   migration_settings   one row per tenant: the importer feature switch (default off, no row = off). The
--                        runtime role may only read it: a settings Action arrives with the slice that turns
--                        the importer on for a tenant (F5 S15), and widens the grant then.
--   migration_job_keys   the per-job key of one quarantined upload, wrapped under the tenant DEK (the keys
--                        custody service, job id as associated data), with the job's TTL. Written outside the
--                        operation kernel, by Upload after the job is recorded (the kernel must never see the wrapped
--                        key), because it can only reduce access: it creates a key and destroys one. "Destroyed" is an empty key_wrapped with destroyed_at set (the same shape as a
--                        shredded tenant_keys row); a trigger makes it final and lets the TTL only shrink.
--                        A job's own state change stays a step-bound Action (migration.job.abort).

-- write-class: migration_settings config
CREATE TABLE public.migration_settings (
  tenant_id uuid PRIMARY KEY REFERENCES public.tenants (id),
  importer_enabled boolean NOT NULL DEFAULT false,
  updated_at timestamptz NOT NULL DEFAULT now()
);

-- write-class: migration_job_keys system
CREATE TABLE public.migration_job_keys (
  tenant_id uuid NOT NULL REFERENCES public.tenants (id),
  job_id uuid NOT NULL,
  key_wrapped bytea NOT NULL,
  key_version integer NOT NULL CHECK (key_version >= 1),
  ttl_seconds integer NOT NULL CHECK (ttl_seconds BETWEEN 1 AND 86400),
  expires_at timestamptz NOT NULL,
  destroyed_at timestamptz,
  destroy_reason text CHECK (destroy_reason IN ('ttl', 'user', 'job_end')),
  blob_deleted_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, job_id),
  FOREIGN KEY (tenant_id, job_id) REFERENCES public.migration_jobs (tenant_id, job_id),
  CHECK ((octet_length(key_wrapped) = 0) = (destroyed_at IS NOT NULL)),
  CHECK ((destroyed_at IS NOT NULL) = (destroy_reason IS NOT NULL))
);
-- The sweep reads the keys that are still live, oldest expiry first.
CREATE INDEX migration_job_keys_live ON public.migration_job_keys (tenant_id, expires_at) WHERE destroyed_at IS NULL;

ALTER TABLE public.migration_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.migration_settings FORCE ROW LEVEL SECURITY;
CREATE POLICY migration_settings_tenant ON public.migration_settings
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

ALTER TABLE public.migration_job_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.migration_job_keys FORCE ROW LEVEL SECURITY;
CREATE POLICY migration_job_keys_tenant ON public.migration_job_keys
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

-- Minimal runtime grants: the switch is read-only here; a key row is created and updated, never deleted.
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON public.migration_settings FROM activediq_app;
REVOKE DELETE, TRUNCATE ON public.migration_job_keys FROM activediq_app;

CREATE FUNCTION public.migration_job_keys_guard() RETURNS trigger
  LANGUAGE plpgsql
  SET search_path = pg_catalog
AS $fn$
BEGIN
  IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR NEW.job_id IS DISTINCT FROM OLD.job_id
     OR NEW.key_version IS DISTINCT FROM OLD.key_version OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
    RAISE EXCEPTION 'migration_job_keys: what a key row is never changes after insert' USING ERRCODE = 'AD403';
  END IF;
  -- The TTL is configurable down only: never longer, never later.
  IF NEW.ttl_seconds > OLD.ttl_seconds OR NEW.expires_at > OLD.expires_at THEN
    RAISE EXCEPTION 'migration_job_keys: the TTL can only be shortened' USING ERRCODE = 'AD403';
  END IF;
  -- A destroyed key stays destroyed: the wrapped key is the only way back to the plaintext.
  IF OLD.destroyed_at IS NOT NULL AND (NEW.key_wrapped IS DISTINCT FROM OLD.key_wrapped
     OR NEW.destroyed_at IS DISTINCT FROM OLD.destroyed_at OR NEW.destroy_reason IS DISTINCT FROM OLD.destroy_reason) THEN
    RAISE EXCEPTION 'migration_job_keys: a destroyed key does not come back' USING ERRCODE = 'AD403';
  END IF;
  -- The only change to the key itself is its destruction.
  IF OLD.destroyed_at IS NULL AND NEW.key_wrapped IS DISTINCT FROM OLD.key_wrapped AND octet_length(NEW.key_wrapped) <> 0 THEN
    RAISE EXCEPTION 'migration_job_keys: a key is replaced only by its destruction' USING ERRCODE = 'AD403';
  END IF;
  IF OLD.blob_deleted_at IS NOT NULL AND NEW.blob_deleted_at IS DISTINCT FROM OLD.blob_deleted_at THEN
    RAISE EXCEPTION 'migration_job_keys: blob_deleted_at is set once' USING ERRCODE = 'AD403';
  END IF;
  RETURN NEW;
END
$fn$;
CREATE TRIGGER migration_job_keys_guard BEFORE UPDATE ON public.migration_job_keys
  FOR EACH ROW EXECUTE FUNCTION public.migration_job_keys_guard();
ALTER TABLE public.migration_job_keys ENABLE ALWAYS TRIGGER migration_job_keys_guard;

COMMENT ON TABLE public.migration_settings IS 'DM-95: a tenant''s importer settings (the feature switch, default off). Tenant table, RLS; read-only for the runtime role until the settings Action lands. Only internal/modules/migration references it in SQL.';
COMMENT ON TABLE public.migration_job_keys IS 'DM-91: the wrapped per-job key of a quarantined upload and the job TTL (down only). Empty key_wrapped with destroyed_at set means crypto-shredded. Tenant table, RLS; no DELETE for the runtime role. Only internal/modules/migration references it in SQL.';
