-- 0080_authn_enrollment_cooling_off: DM-37 cooling-off and notice state for end-user TOTP (T-2144; ENH-09
-- spec §5 and §6.5, DM-37.I7 and I9, TM-TB1-T13). Owner: internal/platform/authn.
--
-- A directory-user enrolment (object_guid set) is born with notice_state 'pending'. The enrolment notice goes to
-- contact data held before the event; only when the mail transport ACCEPTS it does the state become 'sent', and
-- only then does the 24-hour cooling-off start:
--   notice_accepted_at  when the transport accepted the notice.
--   cooling_off_until   notice_accepted_at + 24 hours, written in the same statement as 'sent' (a CHECK ties them).
-- 'failed' (retrying) and 'abandoned' never start it, so such a factor can never satisfy caller verification
-- (DM-37.I9). The state machine is pending -> sent | failed | abandoned, failed -> sent | abandoned; sent and
-- abandoned are final, and the cooling-off window can never be shortened or moved (an attacker with the
-- application role could otherwise pull it forward). The window is stamped from the database clock by the
-- guard trigger when the state becomes 'sent'; any times in the statement are overwritten. Console-account rows keep notice_state NULL.

ALTER TABLE public.authn_authenticator_enrollments
  ADD COLUMN notice_state text CHECK (notice_state IN ('pending', 'sent', 'failed', 'abandoned')),
  ADD COLUMN notice_accepted_at timestamptz,
  ADD COLUMN cooling_off_until timestamptz;

ALTER TABLE public.authn_authenticator_enrollments
  ADD CONSTRAINT authn_enrollments_notice_shape CHECK (
    (account_id IS NULL OR notice_state IS NULL)
    AND ((notice_state = 'sent') = (notice_accepted_at IS NOT NULL AND cooling_off_until IS NOT NULL))
    AND (notice_state = 'sent' OR (notice_accepted_at IS NULL AND cooling_off_until IS NULL))
    AND (cooling_off_until IS NULL OR cooling_off_until = notice_accepted_at + interval '24 hours'));

CREATE OR REPLACE FUNCTION public.authn_enrollments_guard() RETURNS trigger
  LANGUAGE plpgsql
  SET search_path = pg_catalog
AS $fn$
BEGIN
  IF NEW.id IS DISTINCT FROM OLD.id
     OR NEW.account_id IS DISTINCT FROM OLD.account_id OR NEW.connection_id IS DISTINCT FROM OLD.connection_id
     OR NEW.object_guid IS DISTINCT FROM OLD.object_guid OR NEW.method IS DISTINCT FROM OLD.method
     OR NEW.key_version IS DISTINCT FROM OLD.key_version
     OR NEW.created_at IS DISTINCT FROM OLD.created_at OR NEW.expires_at IS DISTINCT FROM OLD.expires_at THEN
    RAISE EXCEPTION 'authn_authenticator_enrollments: identity, subject, key version and expiry are immutable' USING ERRCODE = 'AD403';
  END IF;
  IF NEW.sealed_secret IS DISTINCT FROM OLD.sealed_secret AND NEW.sealed_secret IS NOT NULL THEN
    RAISE EXCEPTION 'authn_authenticator_enrollments: the seed is immutable; re-enrolment is a new row' USING ERRCODE = 'AD403';
  END IF;
  IF NEW.state IS DISTINCT FROM OLD.state
     AND NOT ((OLD.state = 'pending' AND NEW.state IN ('active', 'revoked', 'expired')) OR (OLD.state = 'active' AND NEW.state = 'revoked')) THEN
    RAISE EXCEPTION 'authn_authenticator_enrollments: % -> % is not allowed', OLD.state, NEW.state USING ERRCODE = 'AD403';
  END IF;
  IF OLD.last_used_step IS NOT NULL AND (NEW.last_used_step IS NULL OR NEW.last_used_step < OLD.last_used_step) THEN
    RAISE EXCEPTION 'authn_authenticator_enrollments: last_used_step never decreases' USING ERRCODE = 'AD403';
  END IF;
  IF NEW.confirm_attempts < OLD.confirm_attempts THEN
    RAISE EXCEPTION 'authn_authenticator_enrollments: confirm_attempts never decreases' USING ERRCODE = 'AD403';
  END IF;
  IF OLD.paused_until IS NOT NULL AND (NEW.paused_until IS NULL OR NEW.paused_until < OLD.paused_until) THEN
    RAISE EXCEPTION 'authn_authenticator_enrollments: paused_until never decreases or clears' USING ERRCODE = 'AD403';
  END IF;
  IF NEW.refund_attempt IS DISTINCT FROM OLD.refund_attempt
     AND NOT (NEW.last_used_step IS NOT NULL AND (OLD.last_used_step IS NULL OR NEW.last_used_step > OLD.last_used_step)) THEN
    RAISE EXCEPTION 'authn_authenticator_enrollments: refund_attempt changes only when a step is spent' USING ERRCODE = 'AD403';
  END IF;
  IF NEW.notice_state IS DISTINCT FROM OLD.notice_state THEN
    -- IS NOT DISTINCT / COALESCE: a legacy row (notice_state NULL) has no transition out; it stays fail-closed.
    IF NOT ((OLD.notice_state IS NOT DISTINCT FROM 'pending' AND NEW.notice_state IN ('sent', 'failed', 'abandoned'))
         OR (OLD.notice_state IS NOT DISTINCT FROM 'failed' AND NEW.notice_state IN ('sent', 'abandoned'))) THEN
      RAISE EXCEPTION 'authn_authenticator_enrollments: notice_state % -> % is not allowed', COALESCE(OLD.notice_state, 'NULL'), COALESCE(NEW.notice_state, 'NULL') USING ERRCODE = 'AD403';
    END IF;
    IF NEW.state <> 'active' THEN
      RAISE EXCEPTION 'authn_authenticator_enrollments: a notice is recorded only for an active enrolment' USING ERRCODE = 'AD403';
    END IF;
    -- The window starts at the database clock, never at a time the caller supplies: whatever the statement
    -- said is overwritten, so a backdated or future-dated acceptance cannot be forged.
    IF NEW.notice_state = 'sent' THEN
      NEW.notice_accepted_at := pg_catalog.now();
      NEW.cooling_off_until := pg_catalog.now() + interval '24 hours';
    END IF;
  END IF;
  IF OLD.cooling_off_until IS NOT NULL AND (NEW.cooling_off_until IS DISTINCT FROM OLD.cooling_off_until
     OR NEW.notice_accepted_at IS DISTINCT FROM OLD.notice_accepted_at) THEN
    RAISE EXCEPTION 'authn_authenticator_enrollments: the cooling-off window is never moved' USING ERRCODE = 'AD403';
  END IF;
  RETURN NEW;
END
$fn$;

CREATE OR REPLACE FUNCTION public.authn_enrollments_insert_guard() RETURNS trigger
  LANGUAGE plpgsql
  SET search_path = pg_catalog
AS $fn$
BEGIN
  IF NEW.state <> 'pending' OR NEW.last_used_step IS NOT NULL OR NEW.last_used IS NOT NULL
     OR NEW.confirm_attempts <> 0 OR NEW.paused_until IS NOT NULL OR NEW.expires_at IS NULL
     OR NEW.refund_attempt IS NOT NULL
     OR NEW.notice_accepted_at IS NOT NULL OR NEW.cooling_off_until IS NOT NULL
     OR (NEW.notice_state IS NOT NULL AND NEW.notice_state <> 'pending') THEN
    RAISE EXCEPTION 'authn_authenticator_enrollments: an enrollment starts pending, unused, with an expiry and no notice sent' USING ERRCODE = 'AD403';
  END IF;
  -- A directory user's enrolment always carries a notice still to go; a console account's never does.
  NEW.notice_state := CASE WHEN NEW.object_guid IS NOT NULL THEN 'pending' END;
  NEW.expires_at := LEAST(NEW.expires_at, pg_catalog.now() + interval '10 minutes');
  RETURN NEW;
END
$fn$;
