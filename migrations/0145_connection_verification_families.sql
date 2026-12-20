-- 0145_connection_verification_families: M2b-F11 S3. Owner: internal/directory/connection.
--
-- What a verification run was asked and what it judged, so a write family reads `verified` only on
-- evidence and never on the absence of a missing finding:
--   connection_verifications.enabled_families      the rights families the run was asked about;
--   connection_verification_findings.family        the family of a missing right (0 for every other finding);
--   connection_verification_evidence               one row per family and root whose expectations were judged;
--   connection_verification_roots                  the connector's outcome per managed root.
-- Family numbers are the connector contract's RightsFamily values; the range is checked in Go.
-- Rows stored before this migration read as family 0, no family asked and no evidence: not_checked.

ALTER TABLE public.connection_verifications ADD COLUMN enabled_families smallint[] NOT NULL DEFAULT '{}';
ALTER TABLE public.connection_verification_findings ADD COLUMN family smallint NOT NULL DEFAULT 0 CHECK (family >= 0);

-- write-class: connection_verification_evidence system
CREATE TABLE public.connection_verification_evidence (
  tenant_id uuid NOT NULL REFERENCES public.tenants (id),
  verification_id uuid NOT NULL,
  family smallint NOT NULL CHECK (family > 0),
  root_guid text NOT NULL CHECK (root_guid ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'),
  checked_at timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, verification_id, family, root_guid),
  FOREIGN KEY (tenant_id, verification_id) REFERENCES public.connection_verifications (tenant_id, id)
);

-- write-class: connection_verification_roots system
CREATE TABLE public.connection_verification_roots (
  tenant_id uuid NOT NULL REFERENCES public.tenants (id),
  verification_id uuid NOT NULL,
  root_guid text NOT NULL CHECK (root_guid ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'),
  outcome text NOT NULL CHECK (outcome IN ('evaluated', 'tier0_skipped', 'unreadable', 'not_found')),
  PRIMARY KEY (tenant_id, verification_id, root_guid),
  FOREIGN KEY (tenant_id, verification_id) REFERENCES public.connection_verifications (tenant_id, id)
);

ALTER TABLE public.connection_verification_evidence ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.connection_verification_evidence FORCE ROW LEVEL SECURITY;
CREATE POLICY connection_verification_evidence_tenant ON public.connection_verification_evidence
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
REVOKE UPDATE, DELETE, TRUNCATE ON public.connection_verification_evidence FROM activediq_app;

ALTER TABLE public.connection_verification_roots ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.connection_verification_roots FORCE ROW LEVEL SECURITY;
CREATE POLICY connection_verification_roots_tenant ON public.connection_verification_roots
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
REVOKE UPDATE, DELETE, TRUNCATE ON public.connection_verification_roots FROM activediq_app;

CREATE TRIGGER connection_verification_evidence_append_only BEFORE UPDATE OR DELETE ON public.connection_verification_evidence
  FOR EACH ROW EXECUTE FUNCTION public.connections_append_only();
CREATE TRIGGER connection_verification_roots_append_only BEFORE UPDATE OR DELETE ON public.connection_verification_roots
  FOR EACH ROW EXECUTE FUNCTION public.connections_append_only();
ALTER TABLE public.connection_verification_evidence ENABLE TRIGGER connection_verification_evidence_append_only;
ALTER TABLE public.connection_verification_roots ENABLE TRIGGER connection_verification_roots_append_only;

COMMENT ON TABLE public.connection_verification_evidence IS 'M2b-F11 family evidence of a DM-24 run (tenant table, RLS, append-only). Only internal/directory/connection references it in SQL.';
COMMENT ON TABLE public.connection_verification_roots IS 'M2b-F11 managed root outcomes of a DM-24 run (tenant table, RLS, append-only). Only internal/directory/connection references it in SQL.';
