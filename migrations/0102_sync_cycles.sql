-- 0094_sync_cycles: DM-26 SyncCycle and its DcObservation, the per-cycle record of the sync (T-1200, under
-- T-1188). Owner: internal/directory/sync (owner key `sync`). Its Cycles store is the ONLY writer.
--
--  * One row per sync cycle of one partition (DM-19): an AD naming context (partition = the NC's objectGUID)
--    or one Graph resource of an Entra tenant. It feeds the freshness cause and the Health tab's 30-day
--    timeline (forest-connection spec §8). Freshness reads the newest `complete` row of each partition.
--  * Append-only (X5): the runtime role holds neither UPDATE nor DELETE, there is no lifecycle-state column
--    (the one-word status, the freshness label and the greyed rows are computed when read, DM-26.I5), and a
--    trigger refuses an UPDATE from any role, the owner included. The only deletion is the retention
--    function below.
--  * A `complete` row is inserted in the transaction that commits the cycle's inventory rows and cursor
--    (DM-26.I1), and its data_as_of is that transaction's time. `partial` and `failed` rows are inserted in
--    a transaction of their own and carry NO data_as_of: a cycle that did not complete never moves a
--    partition's data_as_of (DM-26.I2). A failed or partial row carries a registered cause (spec §8.3
--    H1..H14); a complete row carries none.
--  * Identifiers, counts and codes only (DM-26.I3): no DN, name, error text or cookie has a column.
--  * dc_observations holds the per-DC checks of one cycle (reachable, clock skew, invocation id changed).
--    invocation_id_changed and clock_skew_ms are NULL when the cycle did not evaluate them: NULL is "not
--    checked", never "fine".

-- write-class: sync_cycles system
CREATE TABLE public.sync_cycles (
  tenant_id uuid NOT NULL REFERENCES public.tenants (id),
  id uuid NOT NULL DEFAULT gen_random_uuid(),
  connection_id uuid NOT NULL,
  partition text NOT NULL,
  kind text NOT NULL,
  started_at timestamptz NOT NULL,
  completed_at timestamptz NOT NULL,
  -- the commit time of a complete cycle (DM-19.I1); NULL for partial and failed (DM-26.I2)
  data_as_of timestamptz,
  -- the last time a cycle of this partition saw a change; carried forward by a cycle that saw none
  last_change_at timestamptz,
  objects_read integer NOT NULL DEFAULT 0,
  objects_changed integer NOT NULL DEFAULT 0,
  dc_dsa_guid uuid,
  result text NOT NULL,
  cause text,
  -- the partition that failed, for a partial cycle
  failed_partition text,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, connection_id) REFERENCES public.connections (tenant_id, id),
  CONSTRAINT sync_cycles_partition_shape CHECK (
    partition ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' OR partition ~ '^[a-z][a-z0-9_]{0,39}$'),
  CONSTRAINT sync_cycles_partition_not_nil CHECK (partition <> '00000000-0000-0000-0000-000000000000'),
  CONSTRAINT sync_cycles_failed_partition_shape CHECK (failed_partition IS NULL
    OR (failed_partition ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' AND failed_partition <> '00000000-0000-0000-0000-000000000000')
    OR failed_partition ~ '^[a-z][a-z0-9_]{0,39}$'),
  CONSTRAINT sync_cycles_kind_check CHECK (kind IN ('initial', 'incremental', 'full')),
  CONSTRAINT sync_cycles_result_check CHECK (result IN ('complete', 'partial', 'failed')),
  CONSTRAINT sync_cycles_cause_shape CHECK (cause IS NULL OR cause ~ '^H([1-9]|1[0-4])$'),
  CONSTRAINT sync_cycles_cause_iff_not_complete CHECK ((result = 'complete') = (cause IS NULL)),
  CONSTRAINT sync_cycles_as_of_iff_complete CHECK ((result = 'complete') = (data_as_of IS NOT NULL)),
  CONSTRAINT sync_cycles_failed_partition_iff_partial CHECK ((result = 'partial') = (failed_partition IS NOT NULL)),
  CONSTRAINT sync_cycles_counts CHECK (objects_read >= 0 AND objects_changed >= 0 AND objects_changed <= objects_read),
  CONSTRAINT sync_cycles_order CHECK (started_at <= completed_at),
  CONSTRAINT sync_cycles_unique_per_tenant UNIQUE (tenant_id, id, connection_id)
);

-- Freshness: the newest complete row of each partition; the timeline: the last 30 days of a connection.
CREATE INDEX sync_cycles_complete ON public.sync_cycles (tenant_id, connection_id, partition, completed_at DESC)
  WHERE result = 'complete';
CREATE INDEX sync_cycles_timeline ON public.sync_cycles (tenant_id, connection_id, completed_at DESC);
CREATE INDEX sync_cycles_age ON public.sync_cycles (tenant_id, completed_at);

-- write-class: dc_observations system
CREATE TABLE public.dc_observations (
  tenant_id uuid NOT NULL REFERENCES public.tenants (id),
  connection_id uuid NOT NULL,
  dsa_guid uuid NOT NULL,
  observed_at timestamptz NOT NULL,
  cycle_id uuid NOT NULL,
  reachable boolean NOT NULL,
  clock_skew_ms bigint,
  invocation_id_changed boolean,
  error_code text,
  PRIMARY KEY (tenant_id, connection_id, dsa_guid, observed_at),
  FOREIGN KEY (tenant_id, cycle_id, connection_id) REFERENCES public.sync_cycles (tenant_id, id, connection_id),
  CONSTRAINT dc_observations_dsa_not_nil CHECK (dsa_guid <> '00000000-0000-0000-0000-000000000000'),
  CONSTRAINT dc_observations_error_shape CHECK (error_code IS NULL OR error_code ~ '^H([1-9]|1[0-4])$'),
  CONSTRAINT dc_observations_error_iff_unreachable CHECK (reachable = (error_code IS NULL))
);
CREATE INDEX dc_observations_cycle ON public.dc_observations (tenant_id, cycle_id);

-- Rows are never updated, by any role (X5; DM-26.I1). The owner could otherwise rewrite history.
CREATE FUNCTION public.sync_cycles_no_update() RETURNS trigger LANGUAGE plpgsql
  SET search_path = pg_catalog
AS $$
BEGIN
  RAISE EXCEPTION '%: rows are never updated', TG_TABLE_NAME USING ERRCODE = 'AD403';
END $$;
CREATE TRIGGER sync_cycles_no_update BEFORE UPDATE ON public.sync_cycles
  FOR EACH ROW EXECUTE FUNCTION public.sync_cycles_no_update();
CREATE TRIGGER dc_observations_no_update BEFORE UPDATE ON public.dc_observations
  FOR EACH ROW EXECUTE FUNCTION public.sync_cycles_no_update();

ALTER TABLE public.sync_cycles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.sync_cycles FORCE ROW LEVEL SECURITY;
CREATE POLICY sync_cycles_tenant ON public.sync_cycles
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
ALTER TABLE public.dc_observations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.dc_observations FORCE ROW LEVEL SECURITY;
CREATE POLICY dc_observations_tenant ON public.dc_observations
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

REVOKE UPDATE, DELETE ON public.sync_cycles FROM activediq_app;
REVOKE UPDATE, DELETE ON public.dc_observations FROM activediq_app;

-- Retention (DM-26.I4, spec FR-31): a 30-day rolling window, except that the newest complete row of each
-- partition is kept whatever its age, so a connection suspended for longer than the window still knows its
-- data_as_of. The only deletion path: the runtime role has no DELETE, it has EXECUTE on this one function
-- (the pattern of audit_wipe_retired_key). It runs with the owner's rights, which hold DELETE, but row
-- security still applies (FORCE), so the caller's tenant (app.tenant_id) is the only tenant it can touch,
-- and the 30 days are fixed here: no argument can shorten them. A cycle's observations go with it.
-- Returns the number of cycle rows deleted.
CREATE FUNCTION public.sync_cycles_retain() RETURNS bigint
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path = pg_catalog, pg_temp
AS $fn$
DECLARE
  tid uuid := NULLIF(current_setting('app.tenant_id', true), '')::uuid;
  n bigint;
BEGIN
  IF tid IS NULL THEN
    RAISE EXCEPTION 'sync_cycles_retain: no tenant' USING ERRCODE = 'AD403';
  END IF;
  -- doomed: older than the window, and not the newest complete row of its partition
  WITH doomed AS (
    SELECT c.id FROM public.sync_cycles c
     WHERE c.tenant_id = tid AND c.completed_at < now() - interval '30 days'
       AND NOT (c.result = 'complete' AND NOT EXISTS (
         SELECT 1 FROM public.sync_cycles k
          WHERE k.tenant_id = c.tenant_id AND k.connection_id = c.connection_id AND k.partition = c.partition
            AND k.result = 'complete' AND (k.completed_at, k.id) > (c.completed_at, c.id)))),
  gone AS (
    DELETE FROM public.dc_observations o USING doomed d WHERE o.tenant_id = tid AND o.cycle_id = d.id RETURNING 1)
  DELETE FROM public.sync_cycles c USING doomed d WHERE c.tenant_id = tid AND c.id = d.id;
  GET DIAGNOSTICS n = ROW_COUNT;
  RETURN n;
END
$fn$;
REVOKE ALL ON FUNCTION public.sync_cycles_retain() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.sync_cycles_retain() TO activediq_app;

COMMENT ON TABLE public.sync_cycles IS 'DM-26 SyncCycle (tenant table, RLS, append-only): one row per sync cycle of a partition. Identifiers, counts and codes only. Only internal/directory/sync references it in SQL.';
COMMENT ON TABLE public.dc_observations IS 'DM-26 DcObservation (tenant table, RLS, append-only): the per-DC checks of one cycle. NULL clock_skew_ms or invocation_id_changed means not checked.';
COMMENT ON COLUMN public.sync_cycles.data_as_of IS 'Commit time of a complete cycle (DM-19.I1); NULL for partial and failed, which never move it (DM-26.I2).';
COMMENT ON FUNCTION public.sync_cycles_retain() IS 'DM-26.I4: deletes the caller tenant''s cycles older than 30 days, except the newest complete row of each partition. The one DELETE path of sync_cycles and dc_observations.';
