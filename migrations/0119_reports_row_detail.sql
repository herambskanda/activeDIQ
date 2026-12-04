-- 0119_reports_row_detail: the frozen detail of a change-history row (T-2551; reports module doc §3.3b).
-- Owner: internal/modules/reports (run subpackage).
--
-- A change-history run (dataset inventory.object_changes) freezes, with each row, what the docked row detail
-- shows beyond the row's own cells (ADR-0010 rule 3): the object as last seen, the change kind, the attribute
-- names, the actor (activeDIQ operation and principal, or not recorded) and the four member counts, all read
-- once, under the run's scope, while the run is running. The read of the detail never queries a dataset.
--
--  * report_run_rows.detail: that frozen detail as one JSON object; NULL for a row of any other report.
--  * report_run_row_members: the in-scope members of each membership change, one row per (change, side,
--    member), by member GUID with the name as last observed when the run ran. A member outside the run's
--    scope is never stored (it is counted in detail, never named). Written only while the run is running and
--    deleted with the run's rows (cascade), exactly like the rows themselves.

ALTER TABLE public.report_run_rows ADD COLUMN detail jsonb;

-- write-class: report_run_row_members system
CREATE TABLE public.report_run_row_members (
  tenant_id uuid NOT NULL REFERENCES public.tenants (id),
  run_id uuid NOT NULL,
  row_key text NOT NULL,
  side text NOT NULL CHECK (side IN ('add', 'remove')),
  name text NOT NULL CHECK (length(name) <= 1024),
  member_guid uuid NOT NULL,
  PRIMARY KEY (tenant_id, run_id, row_key, side, name, member_guid),
  FOREIGN KEY (tenant_id, run_id, row_key) REFERENCES public.report_run_rows (tenant_id, run_id, row_key) ON DELETE CASCADE
);

ALTER TABLE public.report_run_row_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.report_run_row_members FORCE ROW LEVEL SECURITY;
CREATE POLICY report_run_row_members_tenant ON public.report_run_row_members
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

REVOKE UPDATE, TRUNCATE ON public.report_run_row_members FROM activediq_app;

-- Same rule as report_run_rows_guard: a write needs a running run; a delete only follows a run that is
-- running (a per-DC candidate), failed, cancelled or expired.
CREATE FUNCTION public.report_run_row_members_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
  st text;
BEGIN
  IF TG_OP = 'DELETE' THEN
    SELECT state INTO st FROM public.report_runs WHERE tenant_id = OLD.tenant_id AND id = OLD.run_id;
    IF st IS NULL OR st NOT IN ('running', 'failed', 'cancelled', 'expired') THEN
      RAISE EXCEPTION 'report_run_row_members: rows of a % run are not deleted', COALESCE(st, 'missing') USING ERRCODE = 'AD403';
    END IF;
    RETURN OLD;
  END IF;
  SELECT state INTO st FROM public.report_runs WHERE tenant_id = NEW.tenant_id AND id = NEW.run_id;
  IF st IS NULL OR st <> 'running' THEN
    RAISE EXCEPTION 'report_run_row_members: rows are written only while the run is running (it is %)', COALESCE(st, 'missing') USING ERRCODE = 'AD403';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER report_run_row_members_guard AFTER INSERT OR DELETE ON public.report_run_row_members
  FOR EACH ROW EXECUTE FUNCTION public.report_run_row_members_guard();

COMMENT ON TABLE public.report_run_row_members IS 'The in-scope members of each membership change of a change-history run, frozen with the run (tenant table, RLS). Only internal/modules/reports/run references it in SQL.';
