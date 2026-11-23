-- 0082_inventory_manager_index (T-2019; reports-2-second-slice D11): the users dataset's direct_reports
-- column counts the live objects whose synced `manager` DN equals the user's DN, compared as
-- lower(manager) = lower(dn) because a DN is case-insensitive. This expression index serves that probe
-- per user instead of scanning the connection once per row.
--
--  * Partial on live rows, the count's own filter, so tombstones are not indexed.
--  * tenant_id leads, as in the other directory_objects indexes (row-level security filters on it).
--  * Index only: no column changes, no backfill, nothing to resync.

CREATE INDEX directory_objects_by_manager ON public.directory_objects (tenant_id, connection_id, lower(attributes ->> 'manager'))
  WHERE state = 'live';
