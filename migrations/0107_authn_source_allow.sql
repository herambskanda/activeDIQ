-- 0107_authn_source_allow: the console source-CIDR allow-list (T-1545; threat model §7.6 rule 4, §8.1, ADM-145).
-- Owner: internal/platform/authn.
--
-- One row per tenant holding the CIDRs a sign-in may come from. No row, or an empty array, means "no
-- restriction". The application validates every entry at save (SourceAllow.Set); the CHECK only keeps a
-- row from holding an empty or oversized entry, so a bad value is never read back as allow-all.

-- write-class: authn_source_allow config
CREATE TABLE public.authn_source_allow (
  tenant_id uuid NOT NULL REFERENCES public.tenants (id),
  cidrs text[] NOT NULL CHECK (cardinality(cidrs) <= 256 AND array_position(cidrs, NULL) IS NULL),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id)
);
ALTER TABLE public.authn_source_allow ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.authn_source_allow FORCE ROW LEVEL SECURITY;
CREATE POLICY authn_source_allow_tenant ON public.authn_source_allow
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
REVOKE DELETE, TRUNCATE ON public.authn_source_allow FROM activediq_app;
COMMENT ON TABLE public.authn_source_allow IS 'Console source-CIDR allow-list of a tenant (tenant table, RLS). Only internal/platform/authn references it in SQL.';
