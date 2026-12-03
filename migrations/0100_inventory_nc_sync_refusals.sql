-- 0100_inventory_nc_sync_refusals: the entries a naming context's last completed sync pass refused as
-- malformed (T-1879; T-1250 DomainReport.Refused/RefusedEntries). Owner: internal/directory/inventory
-- (DM-14 NamingContext), read alongside nc_sync_passes (Freshness, T-0949).
--
--  * One row per NC, replaced by each completed pass in the same transaction as RecordPass, so the
--    finding always describes the newest pass: a clean pass writes refused_count 0 and no entries, which
--    clears it. A reader reports a finding only for refused_count > 0.
--  * refused_count is every refused entry; entries holds at most 1000 of them and omitted the rest, so
--    refused_count = jsonb_array_length(entries) + omitted.
--  * entries is a JSON array of {"object": <objectGUID or "">, "attr": <attribute name of ours>,
--    "code": <fixed refusal code>}. It holds identifiers and codes only, never an attribute value: the
--    writer validates the closed shape and the CHECKs below bound the size.

-- write-class: nc_sync_refusals system
CREATE TABLE public.nc_sync_refusals (
  tenant_id uuid NOT NULL REFERENCES public.tenants (id),
  connection_id uuid NOT NULL,
  nc_guid uuid NOT NULL,
  pass_at timestamptz NOT NULL,
  refused_count integer NOT NULL CHECK (refused_count >= 0),
  omitted integer NOT NULL CHECK (omitted >= 0),
  entries jsonb NOT NULL CHECK (jsonb_typeof(entries) = 'array' AND jsonb_array_length(entries) <= 1000),
  PRIMARY KEY (tenant_id, connection_id, nc_guid),
  FOREIGN KEY (tenant_id, connection_id) REFERENCES public.connections (tenant_id, id),
  CHECK (nc_guid <> '00000000-0000-0000-0000-000000000000'),
  CHECK (refused_count = jsonb_array_length(entries) + omitted)
);

ALTER TABLE public.nc_sync_refusals ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.nc_sync_refusals FORCE ROW LEVEL SECURITY;
CREATE POLICY nc_sync_refusals_tenant ON public.nc_sync_refusals
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

REVOKE DELETE ON public.nc_sync_refusals FROM activediq_app;

COMMENT ON TABLE public.nc_sync_refusals IS 'DM-14 per-NC entries the last sync pass refused as malformed: GUID, attribute name and code only (directory table, RLS). Only internal/directory/inventory references it in SQL.';
