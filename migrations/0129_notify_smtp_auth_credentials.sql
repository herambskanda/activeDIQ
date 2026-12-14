-- 0129_notify_smtp_auth_credentials: SMTP AUTH credentials of the relay (DM-82.I1, T-1002).
--
--   smtp_username         the AUTH identity. Not a secret: it may be read back and audited.
--   sealed_smtp_password  the AUTH password, sealed under the tenant data key (keys.Seal, associated data:
--                         tenant, table, row = tenant id, column, key version). Write-only: no read path
--                         returns it; only the mail sender unseals it, for one send.
--   smtp_password_key_version  the DEK version that sealed it (needed to fetch the key to open it).
--
-- The two credential columns exist together or not at all, and only with a relay that protects the
-- connection: a relay with security 'none' never holds credentials, so AUTH is never offered in clear.
-- Changing the relay's host, port or security clears them in the same write (settings.Store).

ALTER TABLE public.notify_settings
  ADD COLUMN smtp_username text CHECK (smtp_username IS NULL OR (char_length(smtp_username) BETWEEN 1 AND 255 AND smtp_username !~ '[\x00-\x1f\x7f]')),
  ADD COLUMN sealed_smtp_password bytea,
  ADD COLUMN smtp_password_key_version integer CHECK (smtp_password_key_version IS NULL OR smtp_password_key_version > 0),
  ADD CONSTRAINT notify_settings_credentials_whole CHECK (
    (smtp_username IS NULL AND sealed_smtp_password IS NULL AND smtp_password_key_version IS NULL)
    OR (smtp_username IS NOT NULL AND sealed_smtp_password IS NOT NULL AND smtp_password_key_version IS NOT NULL)),
  ADD CONSTRAINT notify_settings_credentials_need_tls CHECK (
    smtp_username IS NULL OR coalesce(smtp_security IN ('starttls', 'tls'), false));

COMMENT ON COLUMN public.notify_settings.sealed_smtp_password IS 'SMTP AUTH password sealed under the tenant DEK (DM-82.I1); never returned, never audited.';
