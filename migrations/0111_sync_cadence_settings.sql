-- 0111_sync_cadence_settings: the tenant's directory-sync cadence (T-1199; blueprint §14 flow 1). Owner:
-- internal/directory/sync.
--
--   sync_settings   one row per tenant. incremental_interval_seconds is how often the supervisor queues a
--                   sync.incremental cycle for each active AD connection. No row means the install default
--                   (5 minutes). The bounds (1 minute to 1 hour) are in the CHECK as well as in the writer, so
--                   no other writer can store an interval the supervisor would refuse.
--                   Config class: changed by a principal, so every write takes a step.Step
--                   (internal/directory/sync.SettingsStore.Set).

-- write-class: sync_settings config
CREATE TABLE public.sync_settings (
  tenant_id uuid PRIMARY KEY REFERENCES public.tenants (id),
  incremental_interval_seconds integer NOT NULL CHECK (incremental_interval_seconds BETWEEN 60 AND 3600),
  version integer NOT NULL DEFAULT 1 CHECK (version >= 1),
  updated_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE public.sync_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.sync_settings FORCE ROW LEVEL SECURITY;
CREATE POLICY sync_settings_tenant ON public.sync_settings
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
REVOKE DELETE ON public.sync_settings FROM activediq_app;

COMMENT ON TABLE public.sync_settings IS 'DM-19 sync cadence of the tenant (tenant table, RLS). Only internal/directory/sync references it in SQL.';
