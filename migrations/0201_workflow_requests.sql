-- 0201_workflow_requests: the approval-workflow Request, its decisions and the tenant's switch
-- (M2d-F1 S1; DM-65, DM-66; plan decisions 9 and 10). Owner: internal/modules/workflow.
--
--   workflow_requests            DM-65. One requested change moving through a workflow; it wraps exactly one planned
--                                Operation (unique operation_id). Principal ids are the account ids the operations
--                                table uses (text). The party predicate (internal/modules/workflow/requests) reads
--                                requester_id, current_assignees and former_assignees; a viewer who is none of them
--                                and does not hold workflow.admin sees no row. The ITSM ticket is not copied here: it
--                                is read through the linked operation's write-once external_ref.
--   workflow_approval_decisions  DM-66. Append-only: the runtime role can insert and read, never update or delete.
--                                One approve, reject or pass per decider, stage and plan hash; a reassign may repeat.
--   workflow_decision_comments   The free-text comment of a decision, beside it so that it can be erased (X11)
--                                without touching the decision.
--   workflow_settings            One row per tenant: the switch workflow_enabled (default off) and the last change the
--                                in-app banner reads. Written only by the audited setWorkflowEnabled transaction, which
--                                locks the row FOR UPDATE; new Requests and decisions lock it FOR SHARE. The row is
--                                created on first write, and no row means off.

-- write-class: workflow_requests system
CREATE TABLE public.workflow_requests (
  tenant_id uuid NOT NULL REFERENCES public.tenants (id),
  id uuid NOT NULL,
  operation_id uuid NOT NULL,
  -- The number people quote (R-0112), counted from 1 in the tenant by workflow_settings.last_request_number.
  number bigint NOT NULL CHECK (number >= 1),
  -- The kind: the planned Action's id, copied at the hold (the operations table is the kernel's own).
  action_id text NOT NULL CHECK (action_id <> '' AND length(action_id) <= 200),
  requester_id text NOT NULL CHECK (requester_id <> '' AND length(requester_id) <= 200),
  -- The pinned definition (DM-64.I3). A built-in definition resolved from config carries its config id.
  definition_id text NOT NULL CHECK (definition_id <> '' AND length(definition_id) <= 200),
  definition_version integer NOT NULL CHECK (definition_version >= 1),
  state text NOT NULL CHECK (state IN ('submitted', 'in_review', 'in_approval', 'approved', 'awaiting_run', 'executing',
    'closed', 'rejected', 'cancelled', 'withdrawn', 'expired')),
  -- How a closed Request ended; null for every other state.
  outcome text CHECK (outcome IN ('completed', 'partial', 'failed')),
  -- Why an ExpireRequest or a withdrawal ended it (the six K5 reasons), null while open.
  end_reason text CHECK (end_reason IN ('expired', 'sla', 'withdrawn_by_admin', 'source_changed', 'source_closed', 'feature_disabled')),
  stage integer NOT NULL DEFAULT 0 CHECK (stage >= 0),
  priority text NOT NULL DEFAULT 'normal' CHECK (priority IN ('low', 'normal', 'high', 'urgent')),
  plan_hash text CHECK (plan_hash ~ '^[0-9a-f]{64}$'),
  due_at timestamptz,
  -- Account ids that may decide now, and those who were assignees earlier (they stay parties for reading).
  current_assignees text[] NOT NULL DEFAULT '{}',
  former_assignees text[] NOT NULL DEFAULT '{}',
  -- Why each assignee was assigned (rule, role or dynamic manager), as resolved at submission (DM-64.I2).
  assignee_reasons jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(assignee_reasons) = 'object'),
  version integer NOT NULL DEFAULT 1 CHECK (version >= 1),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  ended_at timestamptz,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, operation_id) REFERENCES public.operations (tenant_id, id),
  CHECK (outcome IS NULL OR state = 'closed'),
  CHECK (end_reason IS NULL OR state IN ('rejected', 'cancelled', 'withdrawn', 'expired'))
);

-- 1:1 with the Operation.
CREATE UNIQUE INDEX workflow_requests_operation ON public.workflow_requests (tenant_id, operation_id);
CREATE UNIQUE INDEX workflow_requests_number ON public.workflow_requests (tenant_id, number);
-- The /requests boxes: mine, and the open list the switch-off drain walks.
CREATE INDEX workflow_requests_requester ON public.workflow_requests (tenant_id, requester_id, created_at DESC, id);
CREATE INDEX workflow_requests_state ON public.workflow_requests (tenant_id, state, created_at DESC, id);
CREATE INDEX workflow_requests_current ON public.workflow_requests USING gin (current_assignees);
CREATE INDEX workflow_requests_former ON public.workflow_requests USING gin (former_assignees);

ALTER TABLE public.workflow_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.workflow_requests FORCE ROW LEVEL SECURITY;
CREATE POLICY workflow_requests_tenant ON public.workflow_requests
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
-- Withdrawal and expiry write a state change, never a delete.
REVOKE DELETE ON public.workflow_requests FROM activediq_app;

COMMENT ON TABLE public.workflow_requests IS 'Approval-workflow Requests, one per planned Operation (tenant table, RLS). Rows are read only through the party predicate.';

-- write-class: workflow_approval_decisions system
CREATE TABLE public.workflow_approval_decisions (
  tenant_id uuid NOT NULL REFERENCES public.tenants (id),
  id uuid NOT NULL,
  request_id uuid NOT NULL,
  stage integer NOT NULL CHECK (stage >= 0),
  decider text NOT NULL CHECK (decider <> '' AND length(decider) <= 200),
  decision text NOT NULL CHECK (decision IN ('approve', 'reject', 'reassign', 'pass')),
  plan_hash text CHECK (plan_hash ~ '^[0-9a-f]{64}$'),
  decided_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, request_id) REFERENCES public.workflow_requests (tenant_id, id)
);

-- A decider decides once per stage and plan hash: a concurrent second decision hits this index (409).
CREATE UNIQUE INDEX workflow_approval_decisions_once ON public.workflow_approval_decisions
  (tenant_id, request_id, stage, decider, COALESCE(plan_hash, '')) WHERE decision IN ('approve', 'reject', 'pass');
CREATE INDEX workflow_approval_decisions_request ON public.workflow_approval_decisions (tenant_id, request_id, decided_at, id);

ALTER TABLE public.workflow_approval_decisions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.workflow_approval_decisions FORCE ROW LEVEL SECURITY;
CREATE POLICY workflow_approval_decisions_tenant ON public.workflow_approval_decisions
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
REVOKE DELETE, UPDATE ON public.workflow_approval_decisions FROM activediq_app;

COMMENT ON TABLE public.workflow_approval_decisions IS 'Append-only approval decisions (tenant table, RLS).';

-- write-class: workflow_decision_comments system
CREATE TABLE public.workflow_decision_comments (
  tenant_id uuid NOT NULL REFERENCES public.tenants (id),
  decision_id uuid NOT NULL,
  -- Free text about people (X11): erased by deleting the row.
  comment text NOT NULL CHECK (comment <> '' AND length(comment) <= 4000),
  PRIMARY KEY (tenant_id, decision_id),
  FOREIGN KEY (tenant_id, decision_id) REFERENCES public.workflow_approval_decisions (tenant_id, id)
);

ALTER TABLE public.workflow_decision_comments ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.workflow_decision_comments FORCE ROW LEVEL SECURITY;
CREATE POLICY workflow_decision_comments_tenant ON public.workflow_decision_comments
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
REVOKE UPDATE ON public.workflow_decision_comments FROM activediq_app;

COMMENT ON TABLE public.workflow_decision_comments IS 'Erasable free-text comments of approval decisions (tenant table, RLS; X11).';

-- write-class: workflow_settings system
CREATE TABLE public.workflow_settings (
  tenant_id uuid PRIMARY KEY REFERENCES public.tenants (id),
  workflow_enabled boolean NOT NULL DEFAULT false,
  -- The last change, for the banner: who, when, which way, and how many open Requests it drained.
  changed_by text CHECK (changed_by <> '' AND length(changed_by) <= 200),
  changed_session text CHECK (length(changed_session) <= 200),
  changed_at timestamptz,
  changed_to boolean,
  drained_count integer NOT NULL DEFAULT 0 CHECK (drained_count >= 0),
  -- The last Request number handed out in this tenant; a Create locks the row, so numbers never repeat.
  last_request_number bigint NOT NULL DEFAULT 0 CHECK (last_request_number >= 0),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CHECK ((changed_by IS NULL) = (changed_at IS NULL) AND (changed_by IS NULL) = (changed_to IS NULL))
);

ALTER TABLE public.workflow_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.workflow_settings FORCE ROW LEVEL SECURITY;
CREATE POLICY workflow_settings_tenant ON public.workflow_settings
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
REVOKE DELETE ON public.workflow_settings FROM activediq_app;

COMMENT ON TABLE public.workflow_settings IS 'Per-tenant approval-workflow switch and last change (tenant table, RLS). Written only by setWorkflowEnabled.';
