-- 0090_health_findings: tenant-scoped health findings (T-2344; ENH-09 AC-ENR-10). Owner: internal/platform/health.
--
--   health_findings  one row per raised finding. A producer raises a finding under a stable key and clears it
--                    when the condition ends; the console lists the open ones. At most one OPEN row per
--                    (tenant, key) (partial unique index), so raising twice is idempotent. A cleared row stays
--                    as history; raising the key again after a clear opens a new row.
--                    The message is a fixed producer text, never a secret or a directory value.

-- write-class: health_findings system
CREATE TABLE public.health_findings (
  tenant_id uuid NOT NULL REFERENCES public.tenants (id),
  id uuid NOT NULL DEFAULT gen_random_uuid(),
  key text NOT NULL CHECK (key ~ '^[a-z][a-z0-9_.]{0,95}$'),
  severity text NOT NULL CHECK (severity IN ('info', 'warning', 'critical')),
  message text NOT NULL CHECK (char_length(message) BETWEEN 1 AND 500),
  raised_at timestamptz NOT NULL,
  cleared_at timestamptz,
  PRIMARY KEY (tenant_id, id),
  CHECK (cleared_at IS NULL OR cleared_at >= raised_at)
);
CREATE UNIQUE INDEX health_findings_one_open ON public.health_findings (tenant_id, key) WHERE cleared_at IS NULL;
CREATE INDEX health_findings_raised ON public.health_findings (tenant_id, raised_at DESC);

ALTER TABLE public.health_findings ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.health_findings FORCE ROW LEVEL SECURITY;
CREATE POLICY health_findings_tenant ON public.health_findings
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
REVOKE DELETE ON public.health_findings FROM activediq_app;

COMMENT ON TABLE public.health_findings IS 'Tenant health findings raised and cleared by producers (tenant table, RLS). Only internal/platform/health/finding references it in SQL.';
