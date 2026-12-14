-- 0131_authn_name_failures_alert: the name-wide break-glass failure alert (E2.13 FR-36, M2b-F7 S1).
-- Owner: internal/platform/authn.
--
-- The delay ladder is now per (name, source prefix), so failures spread over many sources never add up
-- there. authn_an8_name_failures counts an account's evaluated failures in a fixed 24-hour window across
-- all sources; the 101st queues break_glass_name_failures in the AN8-A1 outbox. The counter delays and
-- disables nothing. Only a name that matches an active local account is counted, so the state is bounded
-- at one row per account. It is its own system table so that the anonymous sign-in path never writes the
-- credential table, which is configuration (ADR-0005 rule 10).

-- write-class: authn_an8_name_failures system
CREATE TABLE public.authn_an8_name_failures (
  tenant_id uuid NOT NULL REFERENCES public.tenants (id),
  account_id uuid NOT NULL,
  window_start timestamptz NOT NULL,
  failures integer NOT NULL CHECK (failures >= 0),
  PRIMARY KEY (tenant_id, account_id),
  FOREIGN KEY (tenant_id, account_id) REFERENCES public.authn_accounts (tenant_id, id)
);
ALTER TABLE public.authn_an8_name_failures ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.authn_an8_name_failures FORCE ROW LEVEL SECURITY;
CREATE POLICY authn_an8_name_failures_tenant ON public.authn_an8_name_failures
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
REVOKE DELETE, TRUNCATE ON public.authn_an8_name_failures FROM activediq_app;
COMMENT ON TABLE public.authn_an8_name_failures IS 'AN-8 failures of one account over all sources in the current 24 hours, to raise break_glass_name_failures once per window (tenant table, RLS). Only internal/platform/authn references it in SQL.';

ALTER TABLE public.authn_authority_notices
  DROP CONSTRAINT authn_authority_notices_event_check,
  DROP CONSTRAINT authn_authority_notices_shape;
ALTER TABLE public.authn_authority_notices
  ADD CONSTRAINT authn_authority_notices_event_check CHECK (event IN ('enrolled', 'reset', 'removed', 'break_glass_used', 'break_glass_failures', 'break_glass_name_failures')),
  ADD CONSTRAINT authn_authority_notices_shape CHECK (
    (event IN ('enrolled', 'reset', 'removed') AND recipient_id IS NOT NULL AND subject_id IS NOT NULL AND actor_id IS NOT NULL
       AND source_ip IS NULL AND failure_count IS NULL)
    OR (event = 'break_glass_used' AND recipient_id IS NULL AND subject_id IS NOT NULL AND actor_id IS NULL AND failure_count IS NULL)
    OR (event = 'break_glass_failures' AND recipient_id IS NULL AND subject_id IS NULL AND actor_id IS NULL AND failure_count IS NOT NULL)
    OR (event = 'break_glass_name_failures' AND recipient_id IS NULL AND subject_id IS NOT NULL AND actor_id IS NULL AND failure_count IS NOT NULL));

DROP INDEX public.authn_authority_notices_enqueued;
CREATE INDEX authn_authority_notices_enqueued ON public.authn_authority_notices (tenant_id, created_at)
  WHERE delivered_at IS NOT NULL AND settled_at IS NULL AND given_up_at IS NULL
    AND event IN ('break_glass_used', 'break_glass_failures', 'break_glass_name_failures');
