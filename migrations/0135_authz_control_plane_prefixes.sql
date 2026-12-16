-- 0135_authz_control_plane_prefixes: the control-plane list of the 0037 guard becomes a function
-- (M2d-F1 S0c; DM-36.I4, TM-D17 rule 5). Owner: internal/platform/rbac.
--
-- The guard's own array had drifted from authz.NeverCrosses: siem., notify., audit. and agentfleet. were
-- refused in Go only. The function holds the whole Go list, including workflow.admin and workflow.define,
-- and control_plane_prefixes_db_parity pins the two equal. A later permission family is added by
-- CREATE OR REPLACE of the function alone. An entry ends in "." or is one exact permission name.
--
-- Revokes nothing: the guard fires on insert and update only, and a stored non-account assignment holding
-- a newly listed permission grants nothing at run time (rbac personalOnly).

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
