-- 0143_workflow_resubmit_link (provisional number, taken when the slice lands): a resubmitted Request is
-- a new Request linked to the one it came from, and its operation is held by the kernel until approved
-- (M2d resubmit; ADR-0005 amendment). Owners: internal/platform/operation, internal/modules/workflow.
-- It adds only what the resubmit plan names:
--   operations.link_ref                     The id of the source Request; set once at insert, never changed.
--                                           A row that has one is held by the kernel under hold_reason
--                                           linked_request, whatever the gate answers.
--   operations_hold_reason_check            Gains linked_request (the list of 0142 plus one).
--   workflow_requests.previous_request_id   The Request a resubmission came from. At most one live
--                                           (not withdrawn, not cancelled) child per source.
-- Forward-only. To reverse, drop the columns and re-add the 0142 list once no row holds linked_request.
-- RLS is untouched: both tables keep ENABLE and FORCE ROW LEVEL SECURITY and their tenant policy, and the
-- new foreign key carries the tenant id, so a link cannot cross tenants.

ALTER TABLE public.operations ADD COLUMN link_ref uuid;

ALTER TABLE public.operations DROP CONSTRAINT operations_hold_reason_check;
ALTER TABLE public.operations ADD CONSTRAINT operations_hold_reason_check CHECK (hold_reason IN
  ('blast_radius', 'irreversible', 'step_up', 'undo_needed_approval', 'gate', 'itsm_origin', 'linked_request')) NOT VALID;
ALTER TABLE public.operations VALIDATE CONSTRAINT operations_hold_reason_check;

-- link_ref is write-once: the hold it causes must not be removable by a later UPDATE.
CREATE FUNCTION public.operations_link_ref_once() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
  IF NEW.link_ref IS DISTINCT FROM OLD.link_ref THEN
    RAISE EXCEPTION 'operations.link_ref is write-once' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER operations_link_ref_once BEFORE UPDATE OF link_ref ON public.operations
  FOR EACH ROW EXECUTE FUNCTION public.operations_link_ref_once();
ALTER TABLE public.operations ENABLE ALWAYS TRIGGER operations_link_ref_once;

ALTER TABLE public.workflow_requests ADD COLUMN previous_request_id uuid;
-- The owner runs this with no app.tenant_id and FORCE ROW LEVEL SECURITY binds it, so the key's check of existing
-- rows would see none: NO FORCE for the key (the 0021, 0074 and 0112 window, inside the migration's transaction).
ALTER TABLE public.workflow_requests NO FORCE ROW LEVEL SECURITY;
ALTER TABLE public.workflow_requests ADD CONSTRAINT workflow_requests_previous_fk
  FOREIGN KEY (tenant_id, previous_request_id) REFERENCES public.workflow_requests (tenant_id, id);
ALTER TABLE public.workflow_requests FORCE ROW LEVEL SECURITY;
ALTER TABLE public.workflow_requests ADD CONSTRAINT workflow_requests_previous_not_self
  CHECK (previous_request_id IS NULL OR previous_request_id <> id);
-- One live child per source Request.
CREATE UNIQUE INDEX workflow_requests_one_live_child ON public.workflow_requests (tenant_id, previous_request_id)
  WHERE previous_request_id IS NOT NULL AND state NOT IN ('withdrawn', 'cancelled');
