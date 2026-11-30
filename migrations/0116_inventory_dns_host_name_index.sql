-- 0116_inventory_dns_host_name_index (T-1113; reports-2-second-slice 6.2, 6.4): index keys for the two correlated
-- counts of the grouping reports, found at scale (a lower() comparison is not leakproof, so under row-level
-- security it is a sequential scan per row, and All Managers timed out at 4,000 users).
--
--  * dns_key: the dNSHostName as a lower-cased md5 uuid, generated like dn_key and manager_key (0094), so the
--    duplicate-name count of the computers dataset is an equality on a leakproof type. NULL without a name.
--  * directory_objects_by_manager_key serves the direct-reports count (rep.manager_key = t.dn_key). It replaces
--    directory_objects_by_manager (0106, a lower(manager) expression index no query could use under RLS).
--  * tenant_id leads, as in the other directory_objects indexes (row-level security filters on it).

ALTER TABLE public.directory_objects
  ADD COLUMN dns_key uuid GENERATED ALWAYS AS (
    CASE WHEN jsonb_typeof(attributes -> 'dNSHostName') = 'string' THEN md5(lower(attributes ->> 'dNSHostName'))::uuid END) STORED;

CREATE INDEX directory_objects_by_dns_key ON public.directory_objects (tenant_id, dns_key)
  WHERE state = 'live' AND dns_key IS NOT NULL;
CREATE INDEX directory_objects_by_manager_key ON public.directory_objects (tenant_id, connection_id, manager_key)
  WHERE state = 'live' AND manager_key IS NOT NULL;
DROP INDEX public.directory_objects_by_manager;
