-- 0081_platform_audit_chain: the installation-scope platform audit chain (ADR-0009 section 6, T-0829;
-- ADR-0005 rule 11 for the format). Owner: internal/platform/audit.
--
-- The platform chain records every `platform` Action and operator event beside the tenant's own chain. It
-- has the same envelope, links and signed checkpoints as a tenant chain, with one fixed scope id in place
-- of a tenant id, so cmd/auditverify verifies an export of it unchanged. Registered-global tables (no
-- tenant_id, no RLS: ADR-0002 rule 4): any tenant transaction can reach them, which is how a platform
-- Action commits its tenant record and its platform record in ONE transaction.
--
--   P1  only one scope exists (the CHECK pins scope_id), so there is exactly one platform chain.
--   P2  the runtime role can only add to the event, checkpoint and key tables (UPDATE, DELETE, TRUNCATE
--       revoked). The head is the one mutable table; it is created at genesis only and only moves forward.
--   P3  a checkpoint can only name an event that exists with the same hash.
--   P4  the checkpoint private key is sealed under the installation DEK (T-0715), never stored in clear.

-- write-class: platform_audit_head system
CREATE TABLE public.platform_audit_head (
  scope_id uuid PRIMARY KEY CHECK (scope_id = 'a0d1f1a7-0000-4000-8000-000000000009'::uuid),
  seq bigint NOT NULL CHECK (seq >= 0),
  hash bytea NOT NULL CHECK (octet_length(hash) = 32),
  at timestamptz NOT NULL
);

-- write-class: platform_audit_event system
CREATE TABLE public.platform_audit_event (
  scope_id uuid NOT NULL REFERENCES public.platform_audit_head (scope_id),
  seq bigint NOT NULL CHECK (seq >= 1),
  at timestamptz NOT NULL,
  event_id text NOT NULL CHECK (event_id <> '' AND length(event_id) <= 200),
  kind text NOT NULL CHECK (kind <> '' AND length(kind) <= 200),
  envelope bytea NOT NULL,
  prev_hash bytea NOT NULL CHECK (octet_length(prev_hash) = 32),
  hash bytea NOT NULL CHECK (octet_length(hash) = 32),
  PRIMARY KEY (scope_id, seq)
);

CREATE UNIQUE INDEX platform_audit_event_event_id ON public.platform_audit_event (scope_id, event_id);

-- write-class: platform_audit_checkpoint system
CREATE TABLE public.platform_audit_checkpoint (
  scope_id uuid NOT NULL REFERENCES public.platform_audit_head (scope_id),
  seq bigint NOT NULL CHECK (seq >= 1),
  hash bytea NOT NULL CHECK (octet_length(hash) = 32),
  signed_at timestamptz NOT NULL,
  key_id text NOT NULL CHECK (key_id ~ '^[0-9a-f]{64}$'),
  prev_checkpoint_seq bigint NOT NULL CHECK (prev_checkpoint_seq >= 0 AND prev_checkpoint_seq < seq),
  prev_checkpoint_hash bytea NOT NULL CHECK (octet_length(prev_checkpoint_hash) = 32),
  signature bytea NOT NULL CHECK (octet_length(signature) = 64),
  PRIMARY KEY (scope_id, seq)
);

-- write-class: platform_audit_checkpoint_key system
CREATE TABLE public.platform_audit_checkpoint_key (
  scope_id uuid NOT NULL REFERENCES public.platform_audit_head (scope_id),
  key_id text NOT NULL CHECK (key_id ~ '^[0-9a-f]{64}$'),
  public_key bytea NOT NULL CHECK (octet_length(public_key) = 32),
  sealed_private_key bytea NOT NULL,
  key_version integer NOT NULL CHECK (key_version >= 1),
  ordinal integer NOT NULL CHECK (ordinal >= 1),
  PRIMARY KEY (scope_id, key_id),
  UNIQUE (scope_id, ordinal)
);

REVOKE UPDATE, DELETE, TRUNCATE ON public.platform_audit_event FROM activediq_app;
REVOKE UPDATE, DELETE, TRUNCATE ON public.platform_audit_checkpoint FROM activediq_app;
REVOKE UPDATE, DELETE, TRUNCATE ON public.platform_audit_checkpoint_key FROM activediq_app;
REVOKE DELETE, TRUNCATE ON public.platform_audit_head FROM activediq_app;

COMMENT ON TABLE public.platform_audit_head IS 'ADR-0009 platform chain head (registered-global). The one mutable platform audit table; its row lock serialises appenders. Only internal/platform/audit references it in SQL.';
COMMENT ON TABLE public.platform_audit_event IS 'ADR-0009 platform chain event (registered-global, append-only for the runtime role). Only internal/platform/audit references it in SQL.';
COMMENT ON TABLE public.platform_audit_checkpoint IS 'ADR-0009 platform chain checkpoint (registered-global, append-only). Never purged.';
COMMENT ON TABLE public.platform_audit_checkpoint_key IS 'ADR-0009 platform checkpoint signing key (registered-global, append-only); the private key is sealed under the installation DEK.';

CREATE FUNCTION public.platform_audit_head_guard_insert() RETURNS trigger
  LANGUAGE plpgsql
  SET search_path = pg_catalog
AS $fn$
BEGIN
  IF NEW.seq <> 0 OR NEW.hash IS DISTINCT FROM
     sha256(convert_to('adq-audit-genesis/1', 'UTF8') || '\x00'::bytea || decode(replace(NEW.scope_id::text, '-', ''), 'hex')) THEN
    RAISE EXCEPTION 'platform_audit_head: a head is created at seq 0 with the scope genesis hash' USING ERRCODE = 'AD403';
  END IF;
  NEW.at := now();
  RETURN NEW;
END
$fn$;

CREATE TRIGGER platform_audit_head_guard_insert BEFORE INSERT ON public.platform_audit_head
  FOR EACH ROW EXECUTE FUNCTION public.platform_audit_head_guard_insert();

CREATE FUNCTION public.platform_audit_head_guard_update() RETURNS trigger
  LANGUAGE plpgsql
  SET search_path = pg_catalog
AS $fn$
BEGIN
  IF NEW.scope_id IS DISTINCT FROM OLD.scope_id OR NEW.seq <= OLD.seq OR NEW.at < OLD.at THEN
    RAISE EXCEPTION 'platform_audit_head: the head only moves forward' USING ERRCODE = 'AD403';
  END IF;
  RETURN NEW;
END
$fn$;

CREATE TRIGGER platform_audit_head_guard_update BEFORE UPDATE ON public.platform_audit_head
  FOR EACH ROW EXECUTE FUNCTION public.platform_audit_head_guard_update();

CREATE FUNCTION public.platform_audit_checkpoint_guard_insert() RETURNS trigger
  LANGUAGE plpgsql
  SET search_path = pg_catalog
AS $fn$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM public.platform_audit_event e WHERE e.scope_id = NEW.scope_id AND e.seq = NEW.seq AND e.hash = NEW.hash) THEN
    RAISE EXCEPTION 'platform_audit_checkpoint: no chained event with this seq and hash' USING ERRCODE = 'AD403';
  END IF;
  RETURN NEW;
END
$fn$;

CREATE TRIGGER platform_audit_checkpoint_guard_insert AFTER INSERT ON public.platform_audit_checkpoint
  FOR EACH ROW EXECUTE FUNCTION public.platform_audit_checkpoint_guard_insert();
