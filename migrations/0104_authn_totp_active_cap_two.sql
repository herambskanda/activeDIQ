-- 0104_authn_totp_active_cap_two: lower the active console TOTP enrolment cap from three to two
-- (T-1489; T-0199 security review requirement 4). Step-up re-verification, like sign-in, tests every
-- active enrolment of the account per attempt, so one guessed code is checked against N seeds. Two is
-- the ceiling the review accepted (a current device and a spare). Forward-only: the trigger from 0036
-- stays, only its constant changes. An account that already holds three keeps them (the trigger only
-- guards a transition into 'active'); the application tries at most MaxActiveTOTPPerAccount of them.
-- SQLSTATE AD409 = cap reached, as before.

CREATE OR REPLACE FUNCTION public.authn_enrollments_active_cap() RETURNS trigger
  LANGUAGE plpgsql
  SET search_path = pg_catalog, public
AS $fn$
DECLARE
  active_cap CONSTANT integer := 2;
  n integer;
BEGIN
  IF NEW.account_id IS NULL OR NEW.method <> 'totp' OR NEW.state <> 'active' THEN
    RETURN NEW;
  END IF;
  IF TG_OP = 'UPDATE' AND OLD.state = 'active' THEN
    RETURN NEW;
  END IF;
  IF current_setting('transaction_isolation') NOT IN ('read committed', 'read uncommitted') THEN
    RAISE EXCEPTION 'authn_authenticator_enrollments: activating a TOTP enrolment needs READ COMMITTED (the cap check must see concurrent commits)' USING ERRCODE = 'AD409';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('authn_totp_active_cap:' || NEW.tenant_id::text || ':' || NEW.account_id::text, 0));
  SELECT count(*) INTO n FROM public.authn_authenticator_enrollments
    WHERE tenant_id = NEW.tenant_id AND account_id = NEW.account_id AND method = 'totp' AND state = 'active' AND id <> NEW.id;
  IF n >= active_cap THEN
    RAISE EXCEPTION 'authn_authenticator_enrollments: an account may have at most % active TOTP enrolments', active_cap USING ERRCODE = 'AD409';
  END IF;
  RETURN NEW;
END
$fn$;

