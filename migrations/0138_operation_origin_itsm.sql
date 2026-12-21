-- 0138_operation_origin_itsm: an operation may originate from an ITSM ticket (ADR-0005 amendment
-- M2d-F1, K8). Owner: internal/platform/operation. Widens the origin CHECK only; the hold_reason value
-- itsm_origin belongs to the M2b migration that widens hold_reason.
ALTER TABLE public.operations DROP CONSTRAINT operations_origin_check;
ALTER TABLE public.operations ADD CONSTRAINT operations_origin_check CHECK (origin IN
  ('console', 'api', 'csv', 'workflow', 'automation', 'report_results', 'undo', 'migration', 'itsm'));
