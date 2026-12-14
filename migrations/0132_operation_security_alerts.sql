-- 0132_operation_security_alerts: the operation security alerts (M2b S1a; ADR-0005 rules 7 and 8,
-- ADR-0009 §6). Owner: internal/platform/operation (subpackage opalert).
--
--   security_alerts      one row per alert, inserted in the transaction that decides what it is about.
--                        dedupe_key makes a repeat a no-op. Only the three delivery stamps ever change.
--   security_alert_acks  one tenant owner hiding one alert from their own view. Insert-only. alert_id has
--                        no foreign key: the AN-8 given-up notices are acknowledged here too.
--
-- The built-in tenant-owner role may also hold security.alerts.read and security.alerts.ack (the 0090
-- mechanism: the allow-list below and rbac.BuiltInRoles change together). Forward-only.

-- write-class: security_alerts system
CREATE TABLE public.security_alerts (
  tenant_id uuid NOT NULL REFERENCES public.tenants (id),
  id uuid NOT NULL DEFAULT gen_random_uuid(),
  dedupe_key text NOT NULL CHECK (octet_length(dedupe_key) BETWEEN 1 AND 300),
  reason text NOT NULL CHECK (octet_length(reason) BETWEEN 1 AND 64),
  severity text NOT NULL CHECK (severity IN ('high', 'critical')),
  operation_id text NOT NULL CHECK (octet_length(operation_id) <= 64),
  item_no integer NOT NULL CHECK (item_no >= 0),
  step_no integer NOT NULL CHECK (step_no >= 0),
  attempt integer NOT NULL CHECK (attempt >= 0),
  initiator_ids text[] NOT NULL,
  subject_principal_id text CHECK (octet_length(subject_principal_id) <= 200),
  dc text NOT NULL CHECK (octet_length(dc) <= 255),
  source text NOT NULL CHECK (octet_length(source) <= 64),
  findings jsonb NOT NULL CHECK (jsonb_typeof(findings) = 'array'),
  created_at timestamptz NOT NULL DEFAULT now(),
  delivered_at timestamptz,
  pending_audited_at timestamptz,
  settled_at timestamptz,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, dedupe_key)
);
CREATE INDEX security_alerts_newest ON public.security_alerts (tenant_id, created_at DESC);
CREATE INDEX security_alerts_undelivered ON public.security_alerts (tenant_id, created_at) WHERE delivered_at IS NULL;
CREATE INDEX security_alerts_unsettled ON public.security_alerts (tenant_id, created_at)
  WHERE pending_audited_at IS NULL AND settled_at IS NULL;

-- write-class: security_alert_acks system
CREATE TABLE public.security_alert_acks (
  tenant_id uuid NOT NULL REFERENCES public.tenants (id),
  alert_id uuid NOT NULL,
  principal_id text NOT NULL CHECK (octet_length(principal_id) BETWEEN 1 AND 200),
  step_up boolean NOT NULL,
  acked_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, alert_id, principal_id)
);

ALTER TABLE public.security_alerts ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.security_alerts FORCE ROW LEVEL SECURITY;
CREATE POLICY security_alerts_tenant ON public.security_alerts
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
ALTER TABLE public.security_alert_acks ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.security_alert_acks FORCE ROW LEVEL SECURITY;
CREATE POLICY security_alert_acks_tenant ON public.security_alert_acks
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
REVOKE DELETE, TRUNCATE ON public.security_alerts FROM activediq_app;
REVOKE UPDATE, DELETE, TRUNCATE ON public.security_alert_acks FROM activediq_app;

CREATE FUNCTION public.security_alerts_guard() RETURNS trigger
  LANGUAGE plpgsql
  SET search_path = pg_catalog
AS $fn$
BEGIN
  IF (to_jsonb(NEW) - 'delivered_at' - 'pending_audited_at' - 'settled_at') IS DISTINCT FROM (to_jsonb(OLD) - 'delivered_at' - 'pending_audited_at' - 'settled_at')
     OR (OLD.delivered_at IS NOT NULL AND NEW.delivered_at IS DISTINCT FROM OLD.delivered_at)
     OR (OLD.pending_audited_at IS NOT NULL AND NEW.pending_audited_at IS DISTINCT FROM OLD.pending_audited_at)
     OR (OLD.settled_at IS NOT NULL AND NEW.settled_at IS DISTINCT FROM OLD.settled_at) THEN
    RAISE EXCEPTION 'security_alerts: only the delivery stamps move, once' USING ERRCODE = 'AD403';
  END IF;
  RETURN NEW;
END
$fn$;
CREATE TRIGGER security_alerts_guard BEFORE UPDATE ON public.security_alerts
  FOR EACH ROW EXECUTE FUNCTION public.security_alerts_guard();
-- ALWAYS: session_replication_role = replica must not switch the immutability guard off.
ALTER TABLE public.security_alerts ENABLE ALWAYS TRIGGER security_alerts_guard;

COMMENT ON TABLE public.security_alerts IS 'Security alerts of the operation kernel (tenant table, RLS). Written by internal/platform/operation/opalert.';
COMMENT ON TABLE public.security_alert_acks IS 'Per-owner acknowledgements of security alerts (tenant table, RLS, insert-only).';

CREATE OR REPLACE FUNCTION public.authz_tenant_owner_role_guard() RETURNS trigger
  LANGUAGE plpgsql
  SET search_path = pg_catalog
AS $fn$
BEGIN
  IF TG_TABLE_NAME = 'authz_roles' THEN
    IF TG_OP = 'INSERT' THEN
      IF NEW.role_name = 'tenant-owner' AND NOT NEW.built_in THEN
        RAISE EXCEPTION 'authz: the name tenant-owner is reserved for the built-in role' USING ERRCODE = 'AD403';
      END IF;
    ELSIF OLD.role_name = 'tenant-owner' AND OLD.built_in
       AND (NEW.role_name IS DISTINCT FROM OLD.role_name OR NEW.built_in IS DISTINCT FROM OLD.built_in
            OR NEW.tier IS DISTINCT FROM OLD.tier OR NEW.id IS DISTINCT FROM OLD.id) THEN
      RAISE EXCEPTION 'authz: the built-in tenant-owner role is read-only' USING ERRCODE = 'AD403';
    ELSIF NEW.role_name = 'tenant-owner' AND NOT (OLD.role_name = 'tenant-owner') THEN
      RAISE EXCEPTION 'authz: the name tenant-owner is reserved for the built-in role' USING ERRCODE = 'AD403';
    END IF;
  ELSIF TG_TABLE_NAME = 'authz_role_permissions' THEN
    IF NEW.permission <> ALL (ARRAY['connections.correlation.reconfirm', 'agentfleet.policy.edit', 'agentfleet.keyset.rotate', 'security.alerts.read', 'security.alerts.ack'])
       AND EXISTS (SELECT 1 FROM public.authz_roles r
                   WHERE r.tenant_id = NEW.tenant_id AND r.id = NEW.role_id AND r.role_name = 'tenant-owner' AND r.built_in) THEN
      RAISE EXCEPTION 'authz: the built-in tenant-owner role is read-only' USING ERRCODE = 'AD403';
    END IF;
  ELSE -- authz_assignments
    IF EXISTS (SELECT 1 FROM public.authz_roles r
               WHERE r.tenant_id = NEW.tenant_id AND r.id = NEW.role_id AND r.role_name = 'tenant-owner' AND r.built_in)
       AND (NEW.valid_until IS NOT NULL OR NEW.valid_from > now()) THEN
      RAISE EXCEPTION 'authz: a tenant-owner assignment cannot expire or start later' USING ERRCODE = 'AD403';
    END IF;
  END IF;
  RETURN NEW;
END
$fn$;
