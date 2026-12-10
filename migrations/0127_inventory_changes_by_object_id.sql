-- M2a-F4 S3: the object history pages newest first on (observed_at, change_id). The old per-object index
-- stopped at observed_at, so the planner read every change of the object and sorted it. With change_id in
-- the key the index order is the page order and a page of 50 reads about 50 rows. It replaces the old index
-- (same leading columns), so no write pays for both.
CREATE INDEX directory_object_changes_by_object_id ON public.directory_object_changes (tenant_id, connection_id, object_guid, observed_at DESC, change_id DESC);
DROP INDEX public.directory_object_changes_by_object;
