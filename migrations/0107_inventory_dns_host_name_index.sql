-- 0107_inventory_dns_host_name_index (T-1113; reports-2-second-slice 6.4): the computers dataset's
-- dns_host_name_count column counts the live computers whose dNSHostName equals this one's, compared as
-- lower() because a DNS name is case-insensitive. This expression index serves that probe per computer
-- instead of scanning the tenant once per row.
--
--  * Partial on live computer rows, the count's own filter.
--  * tenant_id leads, as in the other directory_objects indexes (row-level security filters on it).
--  * Index only: no column changes, no backfill, nothing to resync.

CREATE INDEX directory_objects_by_dns_host_name ON public.directory_objects (tenant_id, lower(attributes ->> 'dNSHostName'))
  WHERE state = 'live' AND kind IN ('computer', 'gmsa');
