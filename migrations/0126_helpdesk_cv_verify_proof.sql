-- 0126_helpdesk_cv_verify_proof: a code-factor caller verification becomes 'verified' only through the database
-- checking the code (F-M2b-3, M2b-FIX0, option A'). Owner: internal/modules/helpdesk.
--
-- Before this, helpdesk_cv_guard (0079) allowed issued -> verified to the runtime role with no proof, so a SQL
-- injection or a Go bug could verify any challenge. Now:
--   1. public.helpdesk_cv_verify(p_id, p_technician, p_presented_mac) is SECURITY DEFINER, owned by
--      activediq_owner. It checks tenant, technician, state, expiry and attempts under the row lock, charges the
--      attempt BEFORE it compares, compares the presented MAC (computed by the application, so the MAC key never
--      enters the database) with code_mac, and sets the outcome. It has no TOTP flag and refuses TOTP rows.
--   2. The guard allows issued -> verified for a code factor only when current_user is activediq_owner (inside the
--      definer function that is the function owner; a direct UPDATE by activediq_app is refused). For a TOTP row
--      it requires same-row evidence (attempt + 1, a current window on the database clock). That is hardening
--      against application bugs, NOT a proof of the TOTP code: the database does not check a TOTP.
--   3. verified_at and authorised_until change only in the issued -> verified UPDATE.
--   4. activediq_app can no longer read code_mac: table-wide SELECT is replaced by SELECT on every other column.
--      A future ADD COLUMN on this table is unreadable by activediq_app until its migration adds GRANT SELECT (col).
--
-- Does NOT defend: a fully compromised application role can insert its own challenge with a code_mac it chose (or
-- cancel the open one and insert a fresh one) and verify it, because the application both issues and delivers the
-- code. See knowledge/development/architecture/helpdesk-caller-verification-threat-model.md.
--
-- DDL and grants only, no DML. Forward-only: to undo, a new migration re-issues the 0079 guard body and
-- GRANT SELECT (code_mac).

DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'activediq_owner') THEN
    RAISE EXCEPTION 'role activediq_owner does not exist: the installer must create the owner role before migrating';
  END IF;
  IF current_user <> 'activediq_owner' THEN
    RAISE EXCEPTION 'this migration must run as activediq_owner: the help-desk verify guard compares current_user to it';
  END IF;
  IF pg_has_role('activediq_app', 'activediq_owner', 'MEMBER') THEN
    RAISE EXCEPTION 'activediq_app must not be a member of activediq_owner: it could then pass the issued -> verified guard';
  END IF;
END
$guard$;

CREATE OR REPLACE FUNCTION public.helpdesk_cv_guard() RETURNS trigger
  LANGUAGE plpgsql
  SET search_path = pg_catalog
AS $fn$
DECLARE
  now_ts timestamptz := pg_catalog.clock_timestamp();
BEGIN
  IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR NEW.id IS DISTINCT FROM OLD.id
     OR NEW.technician_id IS DISTINCT FROM OLD.technician_id OR NEW.connection_id IS DISTINCT FROM OLD.connection_id
     OR NEW.object_guid IS DISTINCT FROM OLD.object_guid OR NEW.factor IS DISTINCT FROM OLD.factor
     OR NEW.destination_masked IS DISTINCT FROM OLD.destination_masked OR NEW.code_mac IS DISTINCT FROM OLD.code_mac
     OR NEW.trigger IS DISTINCT FROM OLD.trigger OR NEW.created_at IS DISTINCT FROM OLD.created_at
     OR NEW.expires_at IS DISTINCT FROM OLD.expires_at OR NEW.factor_enrolled_at IS DISTINCT FROM OLD.factor_enrolled_at THEN
    RAISE EXCEPTION 'helpdesk_caller_verifications: identity, binding, code and expiry are never rewritten' USING ERRCODE = 'AD403';
  END IF;
  IF NEW.state IS DISTINCT FROM OLD.state AND NOT (
       (OLD.state = 'issued' AND NEW.state IN ('verified', 'failed', 'expired', 'cancelled'))
    OR (OLD.state = 'verified' AND NEW.state IN ('consumed', 'expired'))) THEN
    RAISE EXCEPTION 'helpdesk_caller_verifications: % -> % is not allowed', OLD.state, NEW.state USING ERRCODE = 'AD403';
  END IF;
  IF NEW.attempts < OLD.attempts OR NEW.attempts > OLD.attempts + 1 OR (NEW.attempts <> OLD.attempts AND OLD.state <> 'issued') THEN
    RAISE EXCEPTION 'helpdesk_caller_verifications: attempts only rise, by one, while issued' USING ERRCODE = 'AD403';
  END IF;
  IF NEW.counted IS DISTINCT FROM OLD.counted AND NOT (OLD.counted AND NOT NEW.counted AND NEW.cancel_reason = 'delivery_failed') THEN
    RAISE EXCEPTION 'helpdesk_caller_verifications: only a delivery failure releases the quota' USING ERRCODE = 'AD403';
  END IF;
  IF OLD.verified_at IS NOT NULL AND (NEW.verified_at IS DISTINCT FROM OLD.verified_at OR NEW.authorised_until IS DISTINCT FROM OLD.authorised_until) THEN
    RAISE EXCEPTION 'helpdesk_caller_verifications: the verified window is never rewritten' USING ERRCODE = 'AD403';
  END IF;
  -- The window is set by the issued -> verified UPDATE and by nothing else.
  IF (NEW.verified_at IS DISTINCT FROM OLD.verified_at OR NEW.authorised_until IS DISTINCT FROM OLD.authorised_until)
     AND NOT (OLD.state = 'issued' AND NEW.state = 'verified') THEN
    RAISE EXCEPTION 'helpdesk_caller_verifications: the verified window is set only when a challenge is verified' USING ERRCODE = 'AD403';
  END IF;
  IF OLD.state = 'issued' AND NEW.state = 'verified' THEN
    IF OLD.factor <> 'totp' THEN
      -- A code factor is verified by public.helpdesk_cv_verify alone: inside that SECURITY DEFINER function
      -- current_user is its owner; a direct UPDATE by the runtime role is refused whatever its columns say.
      IF current_user <> 'activediq_owner' THEN
        RAISE EXCEPTION 'helpdesk_caller_verifications: a code challenge is verified only by helpdesk_cv_verify' USING ERRCODE = 'AD403';
      END IF;
    ELSIF NEW.attempts <> OLD.attempts + 1 OR OLD.attempts >= 3 OR OLD.expires_at <= now_ts
       OR NEW.verified_at IS NULL OR NEW.verified_at < now_ts - interval '10 seconds' OR NEW.verified_at > now_ts + interval '10 seconds'
       OR NEW.authorised_until IS DISTINCT FROM NEW.verified_at + interval '5 minutes' THEN
      -- Same-row evidence only: hardening against a bug, not a proof of the TOTP code (the database cannot check one).
      RAISE EXCEPTION 'helpdesk_caller_verifications: a TOTP challenge is verified in one charged attempt, inside its life, with a current window' USING ERRCODE = 'AD403';
    END IF;
  END IF;
  RETURN NEW;
END
$fn$;

CREATE FUNCTION public.helpdesk_cv_verify(p_id uuid, p_technician text, p_presented_mac bytea)
  RETURNS TABLE (outcome text, attempts integer, verified_at timestamptz, authorised_until timestamptz)
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path = pg_catalog, pg_temp
AS $fn$
#variable_conflict use_column
DECLARE
  v_tenant uuid := NULLIF(pg_catalog.current_setting('app.tenant_id', true), '')::uuid;
  v_tech text;
  v_state text;
  v_factor text;
  v_attempts integer;
  v_expires timestamptz;
  v_mac bytea;
  v_now timestamptz;
BEGIN
  IF v_tenant IS NULL THEN
    RAISE EXCEPTION 'helpdesk_cv_verify: no tenant context' USING ERRCODE = '42501';
  END IF;
  SELECT c.technician_id, c.state, c.factor, c.attempts, c.expires_at, c.code_mac
    INTO v_tech, v_state, v_factor, v_attempts, v_expires, v_mac
    FROM public.helpdesk_caller_verifications c WHERE c.tenant_id = v_tenant AND c.id = p_id FOR UPDATE;
  IF NOT FOUND OR v_tech IS DISTINCT FROM p_technician OR v_state <> 'issued' OR v_factor = 'totp' THEN
    RETURN QUERY SELECT 'refused'::text, NULL::integer, NULL::timestamptz, NULL::timestamptz;
    RETURN;
  END IF;
  v_now := pg_catalog.clock_timestamp();
  IF v_expires <= v_now THEN
    UPDATE public.helpdesk_caller_verifications SET state = 'expired' WHERE tenant_id = v_tenant AND id = p_id;
    RETURN QUERY SELECT 'expired'::text, NULL::integer, NULL::timestamptz, NULL::timestamptz;
    RETURN;
  END IF;
  IF v_attempts >= 3 THEN
    RETURN QUERY SELECT 'refused'::text, NULL::integer, NULL::timestamptz, NULL::timestamptz;
    RETURN;
  END IF;
  v_attempts := v_attempts + 1; -- charged before the comparison
  IF p_presented_mac IS NOT NULL AND v_mac IS NOT NULL AND p_presented_mac = v_mac THEN
    UPDATE public.helpdesk_caller_verifications
       SET state = 'verified', attempts = v_attempts, verified_at = v_now, authorised_until = v_now + interval '5 minutes'
     WHERE tenant_id = v_tenant AND id = p_id;
    RETURN QUERY SELECT 'verified'::text, v_attempts, v_now, v_now + interval '5 minutes';
    RETURN;
  END IF;
  IF v_attempts >= 3 THEN
    UPDATE public.helpdesk_caller_verifications SET state = 'failed', attempts = v_attempts, failed_at = v_now
     WHERE tenant_id = v_tenant AND id = p_id;
    RETURN QUERY SELECT 'failed'::text, v_attempts, NULL::timestamptz, NULL::timestamptz;
    RETURN;
  END IF;
  UPDATE public.helpdesk_caller_verifications SET attempts = v_attempts WHERE tenant_id = v_tenant AND id = p_id;
  RETURN QUERY SELECT 'wrong'::text, v_attempts, NULL::timestamptz, NULL::timestamptz;
END
$fn$;

ALTER FUNCTION public.helpdesk_cv_verify(uuid, text, bytea) OWNER TO activediq_owner;
REVOKE ALL ON FUNCTION public.helpdesk_cv_verify(uuid, text, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.helpdesk_cv_verify(uuid, text, bytea) TO activediq_app;

COMMENT ON FUNCTION public.helpdesk_cv_verify(uuid, text, bytea) IS 'F-M2b-3: the one path by which a code-factor help-desk caller verification becomes verified. Compares the application-computed MAC with code_mac under the row lock; takes the tenant only from app.tenant_id; no TOTP flag, refuses TOTP rows.';

REVOKE SELECT ON public.helpdesk_caller_verifications FROM activediq_app;
GRANT SELECT (tenant_id, id, technician_id, connection_id, object_guid, factor, destination_masked, trigger, state, attempts,
  counted, cancel_reason, created_at, expires_at, delivered_at, failed_at, verified_at, authorised_until, consumed_at,
  consumed_operation, factor_enrolled_at) ON public.helpdesk_caller_verifications TO activediq_app;

COMMENT ON TABLE public.helpdesk_caller_verifications IS 'Help-desk caller-verification challenges (tenant table, RLS): a keyed MAC of a short-lived code, never the code. Only internal/modules/helpdesk references it in SQL. code_mac is readable only by the helpdesk_cv_verify definer: activediq_app has SELECT on every other column, so a whole-row reference (SELECT *, RETURNING *, t.*, t::text, %ROWTYPE) fails for it. A migration that adds a column must add GRANT SELECT (col) for activediq_app.';
