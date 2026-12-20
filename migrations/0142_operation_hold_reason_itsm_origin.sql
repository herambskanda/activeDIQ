-- 0142_operation_hold_reason_itsm_origin: an ITSM-originated write no gate definition claimed is held
-- with hold_reason itsm_origin (ADR-0005 amendment M2d-F1, K8; completes 0138). Owner:
-- internal/platform/operation. The number is provisional and is taken when the slice lands. If another
-- slice has already widened operations_hold_reason_check, the list below must be that list plus
-- itsm_origin. Forward-only; to reverse, re-add the previous list once no row holds itsm_origin.
-- The CHECK is added NOT VALID and validated after, so the ACCESS EXCLUSIVE lock is brief and the scan
-- runs under SHARE UPDATE EXCLUSIVE. FORCE ROW LEVEL SECURITY on operations is untouched.
ALTER TABLE public.operations DROP CONSTRAINT operations_hold_reason_check;
ALTER TABLE public.operations ADD CONSTRAINT operations_hold_reason_check CHECK (hold_reason IN
  ('blast_radius', 'irreversible', 'step_up', 'undo_needed_approval', 'gate', 'itsm_origin')) NOT VALID;
ALTER TABLE public.operations VALIDATE CONSTRAINT operations_hold_reason_check;
