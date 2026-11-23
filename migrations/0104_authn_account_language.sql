-- 0079_authn_account_language: the account's language preference (T-2051; web i18n locale resolution, T-1839).
-- Owner: internal/platform/authn. Adds one nullable column to DM-30 authn_accounts.
--
--   language   a BCP 47 language tag (RFC 5646) the account chose for the console, in canonical case
--              ("de", "pt-BR", "zh-Hant-TW"). NULL means no choice: the console then falls back to the
--              browser's Accept-Language. The API canonicalises before it writes; this check is the
--              backstop and only fixes the shape (primary subtag plus up to six subtags, at most 35 chars),
--              so a new locale never needs a migration. No private-use ("x-") or grandfathered tags.

-- write-class: authn_accounts config
ALTER TABLE public.authn_accounts
  ADD COLUMN language text CONSTRAINT authn_accounts_language CHECK (language IS NULL
    OR (char_length(language) <= 35 AND language ~ '^[A-Za-z]{2,8}(-[A-Za-z0-9]{1,8}){0,6}$' AND language !~* '^(x|i)-'));
