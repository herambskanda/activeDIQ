-- 0140_workflow_request_close: the K7 completion consumer's own state (ADR-0005 amendment M2d-F1, K7).
-- Owner: internal/modules/workflow.
--
--   workflow_request_close_cursors  One row per tenant: how far the audit chain has been read. A null
--                                   last_seq means the sweep of the open Requests is not finished.
--   workflow_request_outcomes       One row per (Request, phase): makes a replayed batch a no-op.

-- write-class: workflow_request_close_cursors system
CREATE TABLE public.workflow_request_close_cursors (
  tenant_id uuid PRIMARY KEY REFERENCES public.tenants (id),
  last_seq bigint CHECK (last_seq >= 0),
  sweep_head bigint CHECK (sweep_head >= 0),
  sweep_after uuid,
  fail_seq bigint CHECK (fail_seq >= 0),
  fail_count integer NOT NULL DEFAULT 0 CHECK (fail_count >= 0)
);

ALTER TABLE public.workflow_request_close_cursors ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.workflow_request_close_cursors FORCE ROW LEVEL SECURITY;
CREATE POLICY workflow_request_close_cursors_tenant ON public.workflow_request_close_cursors
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
REVOKE DELETE ON public.workflow_request_close_cursors FROM activediq_app;

COMMENT ON TABLE public.workflow_request_close_cursors IS 'Audit chain position of the Request completion consumer (tenant table, RLS).';

-- write-class: workflow_request_outcomes system
CREATE TABLE public.workflow_request_outcomes (
  tenant_id uuid NOT NULL REFERENCES public.tenants (id),
  request_id uuid NOT NULL,
  phase text NOT NULL CHECK (phase IN ('started', 'terminal')),
  operation_state text NOT NULL CHECK (operation_state <> '' AND length(operation_state) <= 40),
  recorded_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, request_id, phase),
  FOREIGN KEY (tenant_id, request_id) REFERENCES public.workflow_requests (tenant_id, id)
);

ALTER TABLE public.workflow_request_outcomes ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.workflow_request_outcomes FORCE ROW LEVEL SECURITY;
CREATE POLICY workflow_request_outcomes_tenant ON public.workflow_request_outcomes
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
REVOKE UPDATE, DELETE ON public.workflow_request_outcomes FROM activediq_app;

COMMENT ON TABLE public.workflow_request_outcomes IS 'Operation outcomes recorded on Requests, once per phase (tenant table, RLS).';
