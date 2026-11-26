-- 0110_tier0_verdicts: the connector's per-object tier0 verdict of a connection, with its as-of (T-1239).
-- Owner: internal/directory/inventory (the only SQL that references it).
--
--  * A verification run streams the classifier's whole tier0 set (threat-model §6.4 C1-C19: protected
--    groups and their nested members, DCs, ...). A run that completed with a pass or a refusal replaces
--    the connection's rows in the transaction that records the run; a failed or could-not-verify run
--    leaves the previous rows (their as_of says how old they are). A row exists only for a tier0 object:
--    "no row" means "no stored verdict" and is never read as "not tier0".
--  * object_guid is the canonical GUID text the connector reported, the same form the pinned C13 groups use.
--  * as_of is the start of the run that produced the verdict, never its completion.

-- write-class: tier0_verdicts system
CREATE TABLE public.tier0_verdicts (
  tenant_id uuid NOT NULL REFERENCES public.tenants (id),
  connection_id uuid NOT NULL,
  object_guid uuid NOT NULL,
  bases text[] NOT NULL,
  verification_id uuid NOT NULL,
  as_of timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, connection_id, object_guid),
  FOREIGN KEY (tenant_id, connection_id) REFERENCES public.connections (tenant_id, id),
  CONSTRAINT tier0_verdicts_bases CHECK (cardinality(bases) > 0)
);

ALTER TABLE public.tier0_verdicts ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tier0_verdicts FORCE ROW LEVEL SECURITY;
CREATE POLICY tier0_verdicts_tenant ON public.tier0_verdicts
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

COMMENT ON TABLE public.tier0_verdicts IS 'T-1239 per-object tier0 verdict of the last completed verification (directory table, RLS). Only internal/directory/inventory references it in SQL.';
