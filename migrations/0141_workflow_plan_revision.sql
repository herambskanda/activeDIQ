-- 0141_workflow_plan_revision (provisional number): decisions are keyed by the Operation's plan revision, so a
-- re-plan spends the earlier ones even when the plan hash is unchanged (M2d-F1, SpentObserver).
-- Owner: internal/modules/workflow.
--
--   workflow_requests.plan_revision            The revision the Request now awaits decisions on; 0 until the kernel
--                                              reports one.
--   workflow_approval_decisions.plan_revision  The Request's revision when the decision was recorded.

ALTER TABLE public.workflow_requests ADD COLUMN plan_revision integer NOT NULL DEFAULT 0 CHECK (plan_revision >= 0);
ALTER TABLE public.workflow_approval_decisions ADD COLUMN plan_revision integer NOT NULL DEFAULT 0 CHECK (plan_revision >= 0);

-- A decider decides once per stage, plan hash and plan revision.
DROP INDEX public.workflow_approval_decisions_once;
CREATE UNIQUE INDEX workflow_approval_decisions_once ON public.workflow_approval_decisions
  (tenant_id, request_id, stage, decider, COALESCE(plan_hash, ''), plan_revision) WHERE decision IN ('approve', 'reject', 'pass');
