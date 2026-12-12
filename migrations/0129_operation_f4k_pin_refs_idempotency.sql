-- 0129_operation_f4k_pin_refs_idempotency: the records of the single-object directory write kernel
-- (ADR-0005 amendment M2b-F4K, slice K-S1). Owner: internal/platform/operation.
-- NOTE: the number 0129 is a placeholder; it is taken at landing (main's top at writing was 0128).
--
--   operations.pin_exact          the DC pin was demanded exactly (If-Match, undo): a re-plan never moves it (P2).
--   operations.planning_deadline  when a directory plan that has not persisted is failed by the sweeper (P6).
--   operations.idempotency_fp     the keyed fingerprint of a submit that carried an Idempotency-Key and a
--                                 secret input; nulled after 24 h (P8).
--   operation_directory_refs      the object a verified create, move or restore step produced (P7).
--   operations_undo_inflight      at most one in-flight undo of the same operation (P6).
--
-- Forward-only. There is deliberately no CHECK on state = 'draft': the row is inserted and moved to
-- 'planning' in one transaction, so nothing commits in 'draft', and a per-row CHECK would reject the INSERT.

ALTER TABLE public.operations
  ADD COLUMN pin_exact boolean NOT NULL DEFAULT false,
  ADD COLUMN planning_deadline timestamptz,
  ADD COLUMN idempotency_fp text CHECK (idempotency_fp ~ '^[0-9a-f]{64}$');

-- The sweeper's predicate (planning rows past their deadline) and the purge of idempotency_fp each scan a
-- small set; both indexes are partial so a settled operation costs nothing.
CREATE INDEX operations_planning_deadline ON public.operations (tenant_id, planning_deadline)
  WHERE planning_deadline IS NOT NULL;
CREATE INDEX operations_idempotency_fp ON public.operations (created_at)
  WHERE idempotency_fp IS NOT NULL;

-- write-class: operation_directory_refs system
CREATE TABLE public.operation_directory_refs (
  tenant_id uuid NOT NULL,
  operation_id uuid NOT NULL,
  item_no integer NOT NULL CHECK (item_no >= 0),
  step_no integer NOT NULL CHECK (step_no >= 0),
  connection_id text NOT NULL CHECK (connection_id <> '' AND length(connection_id) <= 200),
  naming_context text NOT NULL CHECK (naming_context <> '' AND length(naming_context) <= 200),
  object_guid uuid NOT NULL,
  container_guid uuid,
  class text NOT NULL CHECK (class <> '' AND length(class) <= 100),
  kind text NOT NULL CHECK (kind IN ('create', 'move', 'restore')),
  recorded_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, operation_id, item_no, step_no),
  FOREIGN KEY (tenant_id, operation_id) REFERENCES public.operations (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX operation_directory_refs_object ON public.operation_directory_refs (tenant_id, connection_id, object_guid);

ALTER TABLE public.operation_directory_refs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.operation_directory_refs FORCE ROW LEVEL SECURITY;
CREATE POLICY operation_directory_refs_tenant ON public.operation_directory_refs
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

-- One in-flight undo per operation. The up script REFUSES when duplicates exist and names their ids; it
-- does not cancel them: SQL cannot append a chained audit event (0008_audit_chain), and a raw state UPDATE
-- would bypass transitions.go. The runbook (upgrade.md) says: reject the extra held undo through the
-- existing reject route (audited), oldest stays, then upgrade.
-- The owner runs this with no app.tenant_id and FORCE ROW LEVEL SECURITY binds the owner too: the check
-- would see no row of any tenant and never refuse. NO FORCE for the check only, inside the migration's one
-- transaction (the 0021, 0074 and 0112 window), then FORCE again.
ALTER TABLE public.operations NO FORCE ROW LEVEL SECURITY;
DO $$
DECLARE dup text;
BEGIN
  SELECT string_agg(o.id::text, ', ' ORDER BY o.id) INTO dup
    FROM public.operations o
   WHERE o.undo_of IS NOT NULL
     AND o.state IN ('draft', 'planning', 'planned', 'awaiting_approval', 'approved', 'queued', 'running', 'cancelling')
     AND EXISTS (SELECT 1 FROM public.operations p
                  WHERE p.tenant_id = o.tenant_id AND p.undo_of = o.undo_of
                    AND p.state IN ('draft', 'planning', 'planned', 'awaiting_approval', 'approved', 'queued', 'running', 'cancelling')
                    AND (p.created_at, p.id) < (o.created_at, o.id));
  IF dup IS NOT NULL THEN
    RAISE EXCEPTION 'duplicate in-flight undo operations (reject the extra ones, oldest stays): %', dup;
  END IF;
END $$;
ALTER TABLE public.operations FORCE ROW LEVEL SECURITY;

CREATE UNIQUE INDEX operations_undo_inflight ON public.operations (tenant_id, undo_of)
  WHERE undo_of IS NOT NULL
    AND state IN ('draft', 'planning', 'planned', 'awaiting_approval', 'approved', 'queued', 'running', 'cancelling');
