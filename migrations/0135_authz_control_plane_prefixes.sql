-- 0135_authz_control_plane_prefixes: the control-plane list of the 0037 guard becomes a function
-- (M2d-F1 S0c; DM-36.I4, TM-D17 rule 5). Owner: internal/platform/rbac.
--
-- The guard's own array had drifted from authz.NeverCrosses: siem., notify., audit., agentfleet.,
-- security. and fleet. were refused in Go only. The function holds the whole Go list, including
-- workflow.admin and workflow.define, plus compliance., which authz.NeverCrosses does not list yet;
-- control_plane_prefixes_db_parity pins that exact difference. A later permission family is added by
-- CREATE OR REPLACE of the function alone. An entry ends in "." or is one exact permission name.
--
-- Existing rows: nothing is deleted or revoked, and the upgrade does not fail. The guard fires on insert
-- and update only, and a stored non-account assignment holding a newly listed permission stays revocable
-- (delegation.assignment.revoke). It grants nothing at run time where authz.NeverCrosses lists the
-- permission (rbac personalOnly); compliance. is not in that list yet, so such a row still grants it. The
-- block at the end reports these rows to the PostgreSQL server log. To list them, as a role that bypasses row-level security:
--
--   SELECT a.tenant_id, a.id AS assignment_id, a.subject_kind, r.role_name, p.permission
--     FROM public.authz_assignments a
--     JOIN public.authz_roles r ON r.tenant_id = a.tenant_id AND r.id = a.role_id
--     LEFT JOIN public.authz_role_permissions p ON p.tenant_id = a.tenant_id AND p.role_id = a.role_id
--          AND EXISTS (SELECT 1 FROM unnest(public.authz_control_plane_prefixes()) x WHERE starts_with(p.permission, x))
--    WHERE a.subject_kind <> 'account' AND a.assignment_state = 'active'
--      AND (p.permission IS NOT NULL OR (r.role_name = 'tenant-owner' AND r.built_in))
--    ORDER BY 1, 2, 5;

CREATE FUNCTION public.authz_control_plane_prefixes() RETURNS text[]
  LANGUAGE sql IMMUTABLE PARALLEL SAFE
  SET search_path = pg_catalog
AS $fn$
  SELECT ARRAY['rbac.', 'authz.', 'delegation.', 'scope.', 'connections.', 'tenant.', 'inventory.tier0_',
               'siem.', 'notify.', 'audit.', 'agentfleet.', 'security.', 'fleet.', 'workflow.admin', 'workflow.define', 'compliance.']::text[]
$fn$;

CREATE OR REPLACE FUNCTION public.authz_control_plane_guard() RETURNS trigger
  LANGUAGE plpgsql
  SET search_path = pg_catalog
AS $fn$
DECLARE
  prefixes text[] := public.authz_control_plane_prefixes();
  rid uuid;
  tid uuid;
BEGIN
  IF TG_TABLE_NAME = 'authz_assignments' THEN
    -- An account subject is unrestricted; a row that is not (becoming) active grants nothing, and must
    -- stay revocable: revoking is the remediation for a permission that became control-plane (DM-36.I4).
    IF NEW.subject_kind = 'account' OR NEW.assignment_state <> 'active' THEN
      RETURN NEW;
    END IF;
    rid := NEW.role_id; tid := NEW.tenant_id;
  ELSE -- authz_role_permissions: a permission added to a role some non-account subject holds
    rid := NEW.role_id; tid := NEW.tenant_id;
    IF NOT EXISTS (SELECT 1 FROM public.authz_assignments a WHERE a.tenant_id = tid AND a.role_id = rid
                   AND a.subject_kind <> 'account' AND a.assignment_state = 'active')
       OR NOT EXISTS (SELECT 1 FROM unnest(prefixes) p WHERE starts_with(NEW.permission, p)) THEN
      RETURN NEW;
    END IF;
    RAISE EXCEPTION 'authz: control-plane authority is personal; clone the role instead' USING ERRCODE = 'AD403';
  END IF;
  IF EXISTS (SELECT 1 FROM public.authz_roles r WHERE r.tenant_id = tid AND r.id = rid AND r.role_name = 'tenant-owner' AND r.built_in)
     OR EXISTS (SELECT 1 FROM public.authz_role_permissions p, unnest(prefixes) x
                WHERE p.tenant_id = tid AND p.role_id = rid AND starts_with(p.permission, x)) THEN
    RAISE EXCEPTION 'authz: control-plane authority is personal; it cannot be given to a group or automation subject' USING ERRCODE = 'AD403';
  END IF;
  RETURN NEW;
END
$fn$;

-- The owner runs this with no app.tenant_id and FORCE ROW LEVEL SECURITY binds the owner too: the report
-- would see no row. NO FORCE for the read only, inside the migration's one transaction, then FORCE again.
ALTER TABLE public.authz_roles NO FORCE ROW LEVEL SECURITY;
ALTER TABLE public.authz_role_permissions NO FORCE ROW LEVEL SECURITY;
ALTER TABLE public.authz_assignments NO FORCE ROW LEVEL SECURITY;
DO $$
DECLARE bad text;
BEGIN
  SELECT string_agg(a.id::text, ', ' ORDER BY a.id) INTO bad
    FROM public.authz_assignments a
    JOIN public.authz_roles r ON r.tenant_id = a.tenant_id AND r.id = a.role_id
   WHERE a.subject_kind <> 'account' AND a.assignment_state = 'active'
     AND ((r.role_name = 'tenant-owner' AND r.built_in)
          OR EXISTS (SELECT 1 FROM public.authz_role_permissions p, unnest(public.authz_control_plane_prefixes()) x
                      WHERE p.tenant_id = a.tenant_id AND p.role_id = a.role_id AND starts_with(p.permission, x)));
  IF bad IS NOT NULL THEN
    RAISE WARNING 'authz: active group or automation assignments hold control-plane authority (revoke them): %', bad;
  END IF;
END $$;
ALTER TABLE public.authz_roles FORCE ROW LEVEL SECURITY;
ALTER TABLE public.authz_role_permissions FORCE ROW LEVEL SECURITY;
ALTER TABLE public.authz_assignments FORCE ROW LEVEL SECURITY;
