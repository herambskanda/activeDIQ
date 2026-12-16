-- 0139_workflow_failure_alerts: failed-change alerts of approval Requests (M2d-F1 S6, ADM-123; spec e2-8
-- FR-33 to FR-43). Owner: internal/modules/workflow.
--
--   workflow_failure_alerts  One row per (Request, recipient, class): class, item counts by state and times.
--                            No name, DN, value, error text or comment has a column (FR-37). Written only in the
--                            transaction that closes or cancels the Request; a recipient changes only
--                            acknowledged_at of their own row.
--   workflow_alert_settings  One row per tenant. No row means every setting is on.
--
-- close_reason records why a Request closed when the state and outcome do not say it: plan_failed after a
-- final approval (closed/failed).

ALTER TABLE public.workflow_requests
  ADD COLUMN close_reason text CHECK (close_reason IN ('plan_failed'));

-- write-class: workflow_failure_alerts system
CREATE TABLE public.workflow_failure_alerts (
  tenant_id uuid NOT NULL REFERENCES public.tenants (id),
  id uuid NOT NULL DEFAULT gen_random_uuid(),
  request_id uuid NOT NULL,
  recipient_account_id uuid NOT NULL,
  class text NOT NULL CHECK (class IN ('item_failed', 'run_failed', 'not_executed', 'run_cancelled')),
  failed integer NOT NULL CHECK (failed >= 0),
  succeeded integer NOT NULL CHECK (succeeded >= 0),
  skipped integer NOT NULL CHECK (skipped >= 0),
  blocked integer NOT NULL CHECK (blocked >= 0),
  cancelled integer NOT NULL CHECK (cancelled >= 0),
  total integer NOT NULL CHECK (total >= 0),
  raised_at timestamptz NOT NULL DEFAULT now(),
  acknowledged_at timestamptz,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, request_id) REFERENCES public.workflow_requests (tenant_id, id)
);

-- De-duplication (FR-39): a replayed close or a second worker inserts nothing.
CREATE UNIQUE INDEX workflow_failure_alerts_once ON public.workflow_failure_alerts (tenant_id, request_id, recipient_account_id, class);
CREATE INDEX workflow_failure_alerts_open ON public.workflow_failure_alerts (tenant_id, recipient_account_id, request_id) WHERE acknowledged_at IS NULL;
-- The hourly mail budget per recipient (FR-39).
CREATE INDEX workflow_failure_alerts_recent ON public.workflow_failure_alerts (tenant_id, recipient_account_id, raised_at);

ALTER TABLE public.workflow_failure_alerts ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.workflow_failure_alerts FORCE ROW LEVEL SECURITY;
CREATE POLICY workflow_failure_alerts_tenant ON public.workflow_failure_alerts
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
REVOKE DELETE ON public.workflow_failure_alerts FROM activediq_app;

COMMENT ON TABLE public.workflow_failure_alerts IS 'Failed-change alerts, one per Request, recipient and class (tenant table, RLS).';

-- write-class: workflow_alert_settings system
CREATE TABLE public.workflow_alert_settings (
  tenant_id uuid PRIMARY KEY REFERENCES public.tenants (id),
  alerts_enabled boolean NOT NULL DEFAULT true,
  notify_admins boolean NOT NULL DEFAULT true,
  email_enabled boolean NOT NULL DEFAULT true,
  changed_by text CHECK (changed_by <> '' AND length(changed_by) <= 200),
  changed_at timestamptz,
  CHECK ((changed_by IS NULL) = (changed_at IS NULL))
);

ALTER TABLE public.workflow_alert_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.workflow_alert_settings FORCE ROW LEVEL SECURITY;
CREATE POLICY workflow_alert_settings_tenant ON public.workflow_alert_settings
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
REVOKE DELETE ON public.workflow_alert_settings FROM activediq_app;

COMMENT ON TABLE public.workflow_alert_settings IS 'Per-tenant failed-change alert settings (tenant table, RLS).';
