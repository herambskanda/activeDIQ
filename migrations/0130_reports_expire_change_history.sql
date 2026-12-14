-- 0130_reports_expire_change_history: stored results of the change-history reports made before the upgrade can
-- hold the DN of an earlier move in their cells and frozen row detail, for callers who may not see that OU
-- (M2a-RDN). Owner: internal/modules/reports. Runs of the five definitions that read inventory.object_changes
-- expire now; their exports expire (or fail, if not yet finished) and the retention job deletes the files.
--
-- expires_at is immutable to the application and a succeeded export does not change, so the two guards are off
-- for this one change. FORCE is lifted because the migration role is bound by row security and sets no tenant.
-- One transaction: the triggers and FORCE are never seen lifted.
ALTER TABLE public.report_runs NO FORCE ROW LEVEL SECURITY;
ALTER TABLE public.report_exports NO FORCE ROW LEVEL SECURITY;
ALTER TABLE public.report_runs DISABLE TRIGGER report_runs_guard;
ALTER TABLE public.report_exports DISABLE TRIGGER report_exports_guard;

-- A queued export job from before the upgrade does not carry the blank-DN mark and could follow a queued rerun.
UPDATE public.report_exports e SET state = 'failed', failure_reason = 'interrupted', finished_at = now(), expires_at = now()
FROM public.report_runs r
WHERE r.tenant_id = e.tenant_id AND r.id = e.run_id AND e.state IN ('queued', 'running')
  AND r.definition_id IN ('usr-06', 'cmp-03', 'grp-05', 'ctc-02', 'ou-02');

UPDATE public.report_exports e SET state = 'expired', expires_at = now()
FROM public.report_runs r
WHERE r.tenant_id = e.tenant_id AND r.id = e.run_id AND e.state = 'succeeded'
  AND r.definition_id IN ('usr-06', 'cmp-03', 'grp-05', 'ctc-02', 'ou-02');

UPDATE public.report_runs SET state = 'expired', expires_at = now()
WHERE state = 'succeeded' AND definition_id IN ('usr-06', 'cmp-03', 'grp-05', 'ctc-02', 'ou-02');

ALTER TABLE public.report_exports ENABLE TRIGGER report_exports_guard;
ALTER TABLE public.report_runs ENABLE TRIGGER report_runs_guard;
ALTER TABLE public.report_exports FORCE ROW LEVEL SECURITY;
ALTER TABLE public.report_runs FORCE ROW LEVEL SECURITY;
