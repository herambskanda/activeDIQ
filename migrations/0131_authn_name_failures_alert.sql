-- 0131_authn_name_failures_alert: the name-wide break-glass failure alert (E2.13 FR-36, M2b-F7 S1).
-- Owner: internal/platform/authn.
--
-- The delay ladder is now per (name, source prefix), so failures spread over many sources never add up
-- there. authn_local_credentials counts an account's evaluated failures in a 24-hour window across all
-- sources; the 101st queues break_glass_name_failures in the AN8-A1 outbox. The counter delays and
-- disables nothing. Only a name that matches an active local account is counted, so the state is bounded.

ALTER TABLE public.authn_local_credentials
  ADD COLUMN failure_window_start timestamptz,
  ADD COLUMN failure_window_count integer NOT NULL DEFAULT 0 CHECK (failure_window_count >= 0);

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
