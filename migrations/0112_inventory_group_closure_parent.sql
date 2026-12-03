-- 0110 (T-1176): the closure stores one hop, not the whole path.
--   parent_guid  the group that holds the member in the shortest path from the group (NULL at depth 1)
-- A row used to keep its full via path (up to 127 uuids): a 127-deep chain over a 2,000-member group stored
-- 312 MB against 59 MB for a flat fan of the same rows, and the refresh rewrote it all. The path is rebuilt at
-- read time by walking parent_guid through the group's own rows (the dataset's closure relation). Derived data.

ALTER TABLE public.inventory_group_members ADD COLUMN parent_guid uuid;
-- The table's owner runs this with no app.tenant_id, and FORCE ROW LEVEL SECURITY binds the owner too: the
-- backfill would see no row of any tenant, and the CHECK below, which sees every row, would then fail. NO FORCE
-- for this one statement, inside the migration's single transaction (the 0021 and 0074 window), then FORCE again.
ALTER TABLE public.inventory_group_members NO FORCE ROW LEVEL SECURITY;
UPDATE public.inventory_group_members SET parent_guid = via[cardinality(via)] WHERE cardinality(via) > 0;
ALTER TABLE public.inventory_group_members FORCE ROW LEVEL SECURITY;
ALTER TABLE public.inventory_group_members DROP COLUMN via;
ALTER TABLE public.inventory_group_members ADD CONSTRAINT inventory_group_members_parent_depth_check
  CHECK ((parent_guid IS NULL) = (depth = 1));
COMMENT ON COLUMN public.inventory_group_members.parent_guid IS 'The group that holds the member on its shortest path from group_guid; NULL at depth 1. The path is rebuilt by walking this column through the same group''s rows.';
