-- 0144_operation_retry_of (provisional number, taken when the slice lands): an operation that retries the
-- failed items of an earlier one names it (M2d retry; ADR-0005 amendment, same amendment as 0143).
-- Owner: internal/platform/operation. It adds only what the retry plan names:
--   operations.retry_of   The id of the operation whose failed items this one plans again; set once at insert,
--                         never changed, and only together with link_ref (the Request the retry came from).
--                         Every plan and re-plan of the row keeps only that operation's failed items.
-- The hold, the one live child per source Request and the Request link are 0143's: nothing else changes.
-- Forward-only. To reverse, drop the column and its trigger once no row names a source.
-- RLS is untouched: operations keeps ENABLE and FORCE ROW LEVEL SECURITY and its tenant policy. retry_of is
-- read only under the tenant (retryFilter), so a value naming another tenant's operation finds no item.

ALTER TABLE public.operations ADD COLUMN retry_of uuid;
ALTER TABLE public.operations ADD CONSTRAINT operations_retry_needs_link
  CHECK (retry_of IS NULL OR (link_ref IS NOT NULL AND retry_of <> id));

-- retry_of is write-once: the filter it drives must not be removable by a later UPDATE.
CREATE FUNCTION public.operations_retry_of_once() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
  IF NEW.retry_of IS DISTINCT FROM OLD.retry_of THEN
    RAISE EXCEPTION 'operations.retry_of is write-once' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER operations_retry_of_once BEFORE UPDATE OF retry_of ON public.operations
  FOR EACH ROW EXECUTE FUNCTION public.operations_retry_of_once();
ALTER TABLE public.operations ENABLE ALWAYS TRIGGER operations_retry_of_once;
