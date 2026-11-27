-- 0111_credential_directory_credentials: DM-11 DirectoryCredential (domain-model DM-11, ADR-0003 F1 and
-- rule 6). Owner: internal/connector/credential (SQL only in credential/sealed).
--
-- The identity a connection uses against its directory. This file holds the sealed kinds' table shape and
-- the invariants the database can state itself; kind entra_certificate is the first implementation
-- (T-1895). The sealed_secret of an entra_certificate row is the PKCS#8 private key activeDIQ generated
-- (I3), AEAD-sealed under the tenant DEK with keys.Seal, bound to tenant, table, row, column and
-- key_version. The public key and the admin-uploaded public certificate sit beside it.
--
--   I1  only credential/sealed names this table; the runtime reads sealed_secret only there.
--   I2  gmsa and keytab_ref hold no secret, and neither does connector_local (CHECK below).
--   I5  identity columns never change; connection_id is written once; a row leaves the live states exactly
--       once, in the transaction that sets replaced_at (rotated) or revokes it; that transaction erases
--       sealed_secret and key_version (CHECK + trigger); rotated and revoked are terminal; there is no
--       DELETE, so DM-24/DM-25 evidence (which names credential_id) keeps resolving.
-- Re-wrapping a live row under a newer data key (key_version, DM-02) rewrites sealed_secret and key_version
-- only; that is not an identity change.
--
-- (tenant_id, id, connection_id) is unique so a later composite foreign key from DM-24/DM-25 can pin the
-- credential and its connection together; those foreign keys arrive with the credential port that writes
-- the rows (the connections build), because today they hold credential IDs no row backs.

-- write-class: directory_credentials config
CREATE TABLE public.directory_credentials (
  tenant_id uuid NOT NULL REFERENCES public.tenants (id),
  id uuid NOT NULL DEFAULT gen_random_uuid(),
  kind text NOT NULL CHECK (kind IN ('gmsa', 'keytab_ref', 'ad_password', 'entra_certificate', 'connector_local')),
  state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'active', 'expiring', 'rotated', 'revoked')),
  -- The one connection this row is bound to (I5). Empty until first bound; written once.
  connection_id uuid,
  -- Public metadata.
  principal_name text NOT NULL DEFAULT '' CHECK (length(principal_name) <= 256),
  principal_sid text NOT NULL DEFAULT '' CHECK (principal_sid = '' OR principal_sid ~ '^S-1-[0-9]+(-[0-9]+)+$'),
  -- Entra application (client) ID, canonical lower-case UUID text.
  app_id text NOT NULL DEFAULT ''
    CHECK (app_id = '' OR app_id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'),
  -- entra_certificate: the public half of the key activeDIQ generated (SPKI DER), set at creation.
  public_key bytea CHECK (public_key IS NULL OR octet_length(public_key) BETWEEN 32 AND 1024),
  -- entra_certificate: the admin-uploaded public certificate (DER), attached once while pending.
  public_cert bytea CHECK (public_cert IS NULL OR octet_length(public_cert) BETWEEN 64 AND 16384),
  -- Lower-case hex SHA-256 of public_cert (the x5t#S256 thumbprint).
  cert_thumbprint text NOT NULL DEFAULT '' CHECK (cert_thumbprint = '' OR cert_thumbprint ~ '^[0-9a-f]{64}$'),
  not_after timestamptz,
  -- The sealed secret and the DM-02 key version it is sealed under; both present or both absent.
  sealed_secret bytea CHECK (sealed_secret IS NULL OR octet_length(sealed_secret) BETWEEN 32 AND 16384),
  key_version integer CHECK (key_version IS NULL OR key_version > 0),
  -- I5: written once, from the connection's ordering stamp (DM-10.I13).
  replaced_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, id, connection_id),
  FOREIGN KEY (tenant_id, connection_id) REFERENCES public.connections (tenant_id, id),
  CONSTRAINT directory_credentials_sealed_pair CHECK ((sealed_secret IS NULL) = (key_version IS NULL)),
  -- I2 and I5: only the sealed kinds hold a secret, only while live; leaving the live states erases it.
  CONSTRAINT directory_credentials_secret_kind CHECK (sealed_secret IS NULL OR kind IN ('ad_password', 'entra_certificate')),
  CONSTRAINT directory_credentials_secret_live CHECK (sealed_secret IS NULL OR state IN ('pending', 'active', 'expiring')),
  CONSTRAINT directory_credentials_entra_shape CHECK (kind <> 'entra_certificate' OR (
    app_id <> '' AND public_key IS NOT NULL
    AND (state IN ('rotated', 'revoked') OR sealed_secret IS NOT NULL)
    AND (state NOT IN ('active', 'expiring') OR public_cert IS NOT NULL)
    AND (public_cert IS NULL) = (cert_thumbprint = '')
    AND (public_cert IS NULL) = (not_after IS NULL))),
  CONSTRAINT directory_credentials_not_entra CHECK (kind = 'entra_certificate' OR (
    public_key IS NULL AND public_cert IS NULL AND cert_thumbprint = '' AND app_id = '')),
  -- I5: a rotated row has replaced_at; a live row has none; a revoked row may be replaced once.
  CONSTRAINT directory_credentials_replaced CHECK (
    (state = 'rotated') <= (replaced_at IS NOT NULL) AND (state IN ('rotated', 'revoked') OR replaced_at IS NULL))
);

CREATE INDEX directory_credentials_conn ON public.directory_credentials (tenant_id, connection_id, created_at, id);
-- A connection has at most one live (not yet replaced) credential bound to it.
CREATE UNIQUE INDEX directory_credentials_one_live ON public.directory_credentials (tenant_id, connection_id)
  WHERE connection_id IS NOT NULL AND replaced_at IS NULL AND state IN ('pending', 'active', 'expiring');

ALTER TABLE public.directory_credentials ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.directory_credentials FORCE ROW LEVEL SECURITY;
CREATE POLICY directory_credentials_tenant ON public.directory_credentials
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

-- Retirement is a state, never a delete (I5): DM-24/DM-25 rows name credential_id.
REVOKE DELETE ON public.directory_credentials FROM activediq_app;

COMMENT ON TABLE public.directory_credentials IS 'DM-11 DirectoryCredential (tenant table, RLS). Only internal/connector/credential/sealed references it in SQL. sealed_secret is an AEAD blob under the tenant DEK; no API surface returns it.';

-- directory_credentials_guard backs up the Go store for I5 whatever writes the row. SECURITY INVOKER with a
-- pinned search_path, as connections_guard.
CREATE FUNCTION public.directory_credentials_guard() RETURNS trigger
  LANGUAGE plpgsql
  SET search_path = pg_catalog
AS $fn$
BEGIN
  -- tenant_id is guarded by the row-level-security WITH CHECK (fitness-tenancy T4).
  IF NEW.id IS DISTINCT FROM OLD.id OR NEW.kind IS DISTINCT FROM OLD.kind
     OR NEW.principal_name IS DISTINCT FROM OLD.principal_name OR NEW.principal_sid IS DISTINCT FROM OLD.principal_sid
     OR NEW.app_id IS DISTINCT FROM OLD.app_id OR NEW.public_key IS DISTINCT FROM OLD.public_key
     OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
    RAISE EXCEPTION 'directory_credentials: identity columns never change (DM-11.I5)' USING ERRCODE = 'AD403';
  END IF;
  -- The certificate is attached once, to a pending row, together with its thumbprint and expiry.
  IF OLD.public_cert IS NOT NULL AND (NEW.public_cert IS DISTINCT FROM OLD.public_cert
       OR NEW.cert_thumbprint IS DISTINCT FROM OLD.cert_thumbprint OR NEW.not_after IS DISTINCT FROM OLD.not_after) THEN
    RAISE EXCEPTION 'directory_credentials: the certificate never changes (DM-11.I5)' USING ERRCODE = 'AD403';
  END IF;
  IF OLD.public_cert IS NULL AND NEW.public_cert IS NOT NULL AND OLD.state <> 'pending' THEN
    RAISE EXCEPTION 'directory_credentials: a certificate is attached only to a pending row' USING ERRCODE = 'AD403';
  END IF;
  -- connection_id is written once (NULL -> value) and never changes.
  IF OLD.connection_id IS NOT NULL AND NEW.connection_id IS DISTINCT FROM OLD.connection_id THEN
    RAISE EXCEPTION 'directory_credentials: connection_id never changes (DM-11.I5)' USING ERRCODE = 'AD403';
  END IF;
  -- replaced_at is written once.
  IF OLD.replaced_at IS NOT NULL AND NEW.replaced_at IS DISTINCT FROM OLD.replaced_at THEN
    RAISE EXCEPTION 'directory_credentials: replaced_at is written once (DM-11.I5)' USING ERRCODE = 'AD403';
  END IF;
  -- A replaced row binds nothing new.
  IF OLD.replaced_at IS NOT NULL AND NEW.connection_id IS DISTINCT FROM OLD.connection_id THEN
    RAISE EXCEPTION 'directory_credentials: a replaced credential is not bound again (DM-11.I5)' USING ERRCODE = 'AD403';
  END IF;
  -- The DM-11 lifecycle. rotated and revoked are terminal; a revoked row is not moved to rotated.
  IF NEW.state IS DISTINCT FROM OLD.state AND (OLD.state, NEW.state) NOT IN (
    ('pending', 'active'),
    ('pending', 'rotated'),
    ('pending', 'revoked'),
    ('active', 'expiring'),
    ('active', 'rotated'),
    ('active', 'revoked'),
    ('expiring', 'rotated'),
    ('expiring', 'revoked')
  ) THEN
    RAISE EXCEPTION 'directory_credentials: % -> % is not a DM-11 transition', OLD.state, NEW.state USING ERRCODE = 'AD403';
  END IF;
  -- Terminal rows change only by the one write of replaced_at on a revoked row, which erases nothing new.
  IF OLD.state IN ('rotated', 'revoked') AND (NEW.state IS DISTINCT FROM OLD.state
       OR NEW.sealed_secret IS NOT NULL OR NEW.key_version IS NOT NULL
       OR (OLD.state = 'rotated' AND NEW IS DISTINCT FROM OLD)) THEN
    RAISE EXCEPTION 'directory_credentials: % is terminal (DM-11.I5)', OLD.state USING ERRCODE = 'AD403';
  END IF;
  RETURN NEW;
END
$fn$;

CREATE TRIGGER directory_credentials_guard BEFORE UPDATE ON public.directory_credentials
  FOR EACH ROW EXECUTE FUNCTION public.directory_credentials_guard();
ALTER TABLE public.directory_credentials ENABLE ALWAYS TRIGGER directory_credentials_guard;

-- A row is born pending and unreplaced: no writer can insert a row that is already active, rotated or
-- revoked, or carries replaced_at.
CREATE FUNCTION public.directory_credentials_guard_insert() RETURNS trigger
  LANGUAGE plpgsql
  SET search_path = pg_catalog
AS $fn$
BEGIN
  IF NEW.state <> 'pending' OR NEW.replaced_at IS NOT NULL THEN
    RAISE EXCEPTION 'directory_credentials: a credential is created pending and unreplaced (DM-11.I5)' USING ERRCODE = 'AD403';
  END IF;
  RETURN NEW;
END
$fn$;

CREATE TRIGGER directory_credentials_guard_insert BEFORE INSERT ON public.directory_credentials
  FOR EACH ROW EXECUTE FUNCTION public.directory_credentials_guard_insert();
ALTER TABLE public.directory_credentials ENABLE ALWAYS TRIGGER directory_credentials_guard_insert;
