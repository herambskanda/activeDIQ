-- Fixture: the trust-anchor reader owns an object other than public.fleet_ca_trust_anchors().
CREATE TABLE items (
  tenant_id uuid NOT NULL REFERENCES tenants (id),
  id uuid NOT NULL DEFAULT gen_random_uuid(),
  name text NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, name)
);
ALTER TABLE items ENABLE ROW LEVEL SECURITY;
ALTER TABLE items FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON items
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
GRANT CREATE ON SCHEMA public TO activediq_catrust;
CREATE SEQUENCE public.stray_seq;
ALTER SEQUENCE public.stray_seq OWNER TO activediq_catrust;
REVOKE CREATE ON SCHEMA public FROM activediq_catrust;
