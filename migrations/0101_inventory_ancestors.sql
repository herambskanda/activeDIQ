-- 0094_inventory_ancestors: a tenant-led edge table (ancestor, object) derived from directory_objects.ancestry, so a
-- subtree count is an index-only probe by ancestor instead of a seq scan of the tenant (ADR-0018, T-2295).
--
--  * Why: `ancestry @> ARRAY[guid]` is not leakproof, so under FORCE RLS the GIN directory_objects_by_ancestry is never
--    used and every subtree count of ou-01 is a seq scan of directory_objects (T-2026). The edges are plain B-tree rows
--    (tenant_id, connection_id, ancestor_guid, object_guid), read through the policy's own tenant_id qual.
--  * inventory_ancestors holds one row per (object, element of its ancestry). It has no text, no scope column and no
--    foreign key to directory_objects: the three statement-level triggers below keep it equal to the arrays, for every
--    writer. A row with ancestry '{}' (including an over-long chain stored as unknown) has no edges. Tombstoned rows keep
--    the edges of their last ancestry, as they keep the array.
--  * It is a derived table. Nothing but the triggers writes it (ADR-0018 rule 1, security review T-2294 finding 4). The
--    reader must join the scoped directory_objects anchor on (connection_id, object_guid): the edge table carries no scope.
--  * The function is SECURITY INVOKER with a fixed search_path, schema-qualifies everything and takes tenant_id from the
--    source row, never from current_setting. EXECUTE is not granted to the runtime role.
--  * PostgreSQL refuses transition tables on a trigger with a column list or more than one event: three triggers. The
--    UPDATE trigger has no column list, and compares the whole edge set of the old and new images, so a change of
--    ancestry, connection_id or tenant_id (a primary-key change, where the two images cannot be joined) both move the edges.
--  * Backfill: under FORCE with no tenant set the migration owner sees no rows. As in 0021, 0047 and 0074, FORCE is lifted
--    for the one statement, inside this migration's single transaction, with tenant_id copied from the source row.
--  * public.inventory_ancestors_rebuild() is the rebuild statement: it replaces the edges of the tenant named by
--    app.tenant_id with the ones the arrays give (repair after restore, or after a drift AN1 detects). Owner only.
--  * VACUUM (ANALYZE) cannot run in a transaction: the "-- after:" line is run by the migration runner, so an Index Only
--    Scan does not fetch heap pages.
--
-- The runtime role keeps SELECT, INSERT and DELETE and has no UPDATE and no TRUNCATE (TRUNCATE ignores row security).

-- write-class: inventory_ancestors system
CREATE TABLE public.inventory_ancestors (
  tenant_id uuid NOT NULL REFERENCES public.tenants (id),
  connection_id uuid NOT NULL,
  ancestor_guid uuid NOT NULL,
  object_guid uuid NOT NULL,
  PRIMARY KEY (tenant_id, connection_id, ancestor_guid, object_guid)
);

ALTER TABLE public.inventory_ancestors ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.inventory_ancestors FORCE ROW LEVEL SECURITY;
CREATE POLICY inventory_ancestors_tenant ON public.inventory_ancestors
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

REVOKE ALL ON public.inventory_ancestors FROM PUBLIC;
REVOKE UPDATE, TRUNCATE ON public.inventory_ancestors FROM activediq_app;

COMMENT ON TABLE public.inventory_ancestors IS 'Ancestor edges (tenant_id, connection_id, ancestor_guid, object_guid), one per element of directory_objects.ancestry, so a subtree count reads a tenant-led B-tree under row security (directory table, RLS, derived). Maintained only by the triggers of directory_objects; read only as a RelEdge joined to the scoped directory_objects anchor, never counted alone.';

CREATE FUNCTION public.inventory_ancestors_sync() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, public AS $sync$
BEGIN
  IF TG_OP = 'INSERT' THEN
    INSERT INTO public.inventory_ancestors (tenant_id, connection_id, ancestor_guid, object_guid)
    SELECT DISTINCT n.tenant_id, n.connection_id, a.ancestor_guid, n.object_guid
    FROM new_objs n CROSS JOIN LATERAL unnest(n.ancestry) AS a(ancestor_guid)
    ON CONFLICT DO NOTHING;
  ELSIF TG_OP = 'DELETE' THEN
    DELETE FROM public.inventory_ancestors p
    USING (SELECT DISTINCT o.tenant_id, o.connection_id, a.ancestor_guid, o.object_guid
           FROM old_objs o CROSS JOIN LATERAL unnest(o.ancestry) AS a(ancestor_guid)) d
    WHERE p.tenant_id = d.tenant_id AND p.connection_id = d.connection_id
      AND p.ancestor_guid = d.ancestor_guid AND p.object_guid = d.object_guid;
  ELSIF TG_OP = 'UPDATE' THEN
    -- Fast exit: the common statement (an attribute upsert, a state change) leaves every key and ancestry as it was,
    -- so one anti-join decides there is nothing to move and the set comparison below is never planned or run.
    IF NOT EXISTS (SELECT 1 FROM new_objs y
                   WHERE NOT EXISTS (SELECT 1 FROM old_objs x WHERE x.tenant_id = y.tenant_id AND x.connection_id = y.connection_id
                                     AND x.object_guid = y.object_guid AND x.ancestry = y.ancestry)) THEN
      RETURN NULL;
    END IF;
    -- Only rows whose ancestry changed, or whose key changed (no counterpart with the same key and ancestry in the
    -- other image), contribute edges: an ordinary attribute update writes nothing. The edges of the two images are
    -- then compared as sets, so a connection_id change (a new key) moves its edges and a swap of keys is harmless.
    WITH o AS (
      SELECT DISTINCT x.tenant_id, x.connection_id, a.ancestor_guid, x.object_guid
      FROM old_objs x CROSS JOIN LATERAL unnest(x.ancestry) AS a(ancestor_guid)
      WHERE NOT EXISTS (SELECT 1 FROM new_objs y WHERE y.tenant_id = x.tenant_id AND y.connection_id = x.connection_id
                        AND y.object_guid = x.object_guid AND y.ancestry = x.ancestry)
    ), n AS (
      SELECT DISTINCT x.tenant_id, x.connection_id, a.ancestor_guid, x.object_guid
      FROM new_objs x CROSS JOIN LATERAL unnest(x.ancestry) AS a(ancestor_guid)
      WHERE NOT EXISTS (SELECT 1 FROM old_objs y WHERE y.tenant_id = x.tenant_id AND y.connection_id = x.connection_id
                        AND y.object_guid = x.object_guid AND y.ancestry = x.ancestry)
    ), gone AS (
      DELETE FROM public.inventory_ancestors p
      USING (SELECT * FROM o EXCEPT SELECT * FROM n) d
      WHERE p.tenant_id = d.tenant_id AND p.connection_id = d.connection_id
        AND p.ancestor_guid = d.ancestor_guid AND p.object_guid = d.object_guid
      RETURNING 1
    )
    INSERT INTO public.inventory_ancestors (tenant_id, connection_id, ancestor_guid, object_guid)
    SELECT * FROM (SELECT * FROM n EXCEPT SELECT * FROM o) d
    ON CONFLICT DO NOTHING;
  END IF;
  RETURN NULL;
END
$sync$;

REVOKE ALL ON FUNCTION public.inventory_ancestors_sync() FROM PUBLIC, activediq_app;

-- The rebuild statement: the edges of the tenant named by app.tenant_id become exactly what the arrays give.
CREATE FUNCTION public.inventory_ancestors_rebuild() RETURNS bigint
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, public AS $rebuild$
DECLARE
  t uuid := NULLIF(current_setting('app.tenant_id', true), '')::uuid;
  n bigint;
BEGIN
  IF t IS NULL THEN
    RAISE EXCEPTION 'inventory_ancestors_rebuild: app.tenant_id is not set';
  END IF;
  DELETE FROM public.inventory_ancestors WHERE tenant_id = t;
  INSERT INTO public.inventory_ancestors (tenant_id, connection_id, ancestor_guid, object_guid)
  SELECT DISTINCT d.tenant_id, d.connection_id, a.ancestor_guid, d.object_guid
  FROM public.directory_objects d CROSS JOIN LATERAL unnest(d.ancestry) AS a(ancestor_guid)
  WHERE d.tenant_id = t;
  GET DIAGNOSTICS n = ROW_COUNT;
  RETURN n;
END
$rebuild$;

REVOKE ALL ON FUNCTION public.inventory_ancestors_rebuild() FROM PUBLIC, activediq_app;

-- Backfill the edges of the rows that exist (see the header for the NO FORCE window).
ALTER TABLE public.directory_objects NO FORCE ROW LEVEL SECURITY;
ALTER TABLE public.inventory_ancestors NO FORCE ROW LEVEL SECURITY;
INSERT INTO public.inventory_ancestors (tenant_id, connection_id, ancestor_guid, object_guid)
SELECT DISTINCT d.tenant_id, d.connection_id, a.ancestor_guid, d.object_guid
FROM public.directory_objects d CROSS JOIN LATERAL unnest(d.ancestry) AS a(ancestor_guid);
ALTER TABLE public.directory_objects FORCE ROW LEVEL SECURITY;
ALTER TABLE public.inventory_ancestors FORCE ROW LEVEL SECURITY;

CREATE TRIGGER directory_objects_anc_insert AFTER INSERT ON public.directory_objects
  REFERENCING NEW TABLE AS new_objs FOR EACH STATEMENT EXECUTE FUNCTION public.inventory_ancestors_sync();
CREATE TRIGGER directory_objects_anc_delete AFTER DELETE ON public.directory_objects
  REFERENCING OLD TABLE AS old_objs FOR EACH STATEMENT EXECUTE FUNCTION public.inventory_ancestors_sync();
CREATE TRIGGER directory_objects_anc_update AFTER UPDATE ON public.directory_objects
  REFERENCING OLD TABLE AS old_objs NEW TABLE AS new_objs FOR EACH STATEMENT EXECUTE FUNCTION public.inventory_ancestors_sync();

-- after: VACUUM (ANALYZE) public.inventory_ancestors
