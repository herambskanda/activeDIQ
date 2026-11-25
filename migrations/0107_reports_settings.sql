-- 0105_reports_settings: the tenant's report settings (T-0969; modules/reports.md §11, reports-2a.md §8.1, row B15).
-- Owner: internal/modules/reports.
--
--   report_settings   one row per tenant. retention_days is how long a finished run's stored result and its
--                     exports are kept, from finished_at. No row means the install default of 7 days. Written
--                     only by the reports.retention.set Action. Record retention (30 days after expires_at) is
--                     fixed and not a setting.

-- write-class: report_settings config
CREATE TABLE public.report_settings (
  tenant_id uuid PRIMARY KEY REFERENCES public.tenants (id),
  retention_days integer NOT NULL CHECK (retention_days BETWEEN 1 AND 30),
  version integer NOT NULL DEFAULT 1 CHECK (version >= 1),
  updated_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE public.report_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.report_settings FORCE ROW LEVEL SECURITY;
CREATE POLICY report_settings_tenant ON public.report_settings
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
REVOKE DELETE ON public.report_settings FROM activediq_app;

COMMENT ON TABLE public.report_settings IS 'Tenant report settings: result and export retention in days (tenant table, RLS). Written by reports.retention.set.';
