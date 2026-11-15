-- 0080_connection_domain_controllers: DM-15 persistence (T-2156). Owner: internal/directory/connection.
--
-- domain_controllers: the DCs of a connection as the last sync cycle saw them, so connection health
-- (dcReachable / dcTotal, lag thresholds; T-1851) is answered from the database with no live directory call.
-- Written only by the sync cycle, which replaces the connection's set from the connector's Describe answer.
--   dsa_guid   objectGUID of the DC's NTDS Settings object (never a DN or host name: a rebuilt DC keeps its key).
--   reachable  whether the connector reached the DC in that cycle.
--   last_seen  when a cycle last saw the DC reachable; NULL if it never was.
--   observed_at when a cycle last saw the DC at all.
--
-- connections.sync_interval_seconds: the persisted per-connection sync cadence. Decision (T-2156): a column on
-- the connection, not a platform-config default, because the cadence differs per forest (a 200k-object forest
-- and a lab) and health lag thresholds are judged per connection. The default, 3600, equals the platform
-- default ACTIVEDIQ_SYNC_INTERVAL; the bounds equal config.MinSyncInterval and config.MaxSyncInterval.

ALTER TABLE public.connections
  ADD COLUMN sync_interval_seconds integer NOT NULL DEFAULT 3600
  CHECK (sync_interval_seconds BETWEEN 300 AND 86400);

-- write-class: domain_controllers system
CREATE TABLE public.domain_controllers (
  tenant_id uuid NOT NULL REFERENCES public.tenants (id),
  connection_id uuid NOT NULL,
  dsa_guid uuid NOT NULL,
  reachable boolean NOT NULL,
  last_seen timestamptz,
  observed_at timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, connection_id, dsa_guid),
  FOREIGN KEY (tenant_id, connection_id) REFERENCES public.connections (tenant_id, id)
);

ALTER TABLE public.domain_controllers ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.domain_controllers FORCE ROW LEVEL SECURITY;
CREATE POLICY domain_controllers_tenant ON public.domain_controllers
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

COMMENT ON TABLE public.domain_controllers IS 'DM-15 DCs of a connection as the last sync cycle saw them (tenant table, RLS). Only internal/directory/connection references it in SQL.';
