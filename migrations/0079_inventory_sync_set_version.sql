-- 0079_inventory_sync_set_version: the version of the sync set a naming context's last pass ran with
-- (T-2018). Owner: internal/directory/inventory (DM-14).
--
-- When the sync set grows (a new attribute is requested), the resync that follows adds new keys to
-- every object's attributes bag. Those first appearances are not edits: the change history compares
-- the version the connection last synced with to the version each key was introduced in, and ignores
-- a key that did not exist for the previous pass. Rows existing before this migration were written
-- under version 1, the sync set of that time.

ALTER TABLE public.nc_sync_passes ADD COLUMN sync_set_version integer NOT NULL DEFAULT 1 CHECK (sync_set_version >= 1);
