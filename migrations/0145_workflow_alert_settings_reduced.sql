-- 0145_workflow_alert_settings_reduced: whether the last alert-settings change told fewer people (M2d-F1 S6,
-- FR-40). The 14-day banner to the other admins is shown only for a reduction; a later widening clears it.
-- Owner: internal/modules/workflow.

ALTER TABLE public.workflow_alert_settings
  ADD COLUMN last_change_reduced boolean NOT NULL DEFAULT false;
