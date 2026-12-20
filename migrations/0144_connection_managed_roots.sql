-- 0144_connection_managed_roots: M2b-F11 S2 (T-1749). Owner: internal/directory/connection.
--
-- connection_managed_roots: the subtrees (by objectGUID, never by DN) an administrator allows activeDIQ to
-- write in on a connection. A root widens what the product may write, so it is set only through
-- connection.Service.SetManagedRoots, which refuses missing and Tier-0 objects and audits before and after
-- (the audit chain is the history; the table holds only the current set). The set is replaced by DELETE and
-- INSERT, never updated in place.
--
-- connection_managed_root_state: when the set last changed. Evidence of a verification started before
-- roots_changed_at says nothing about the current set, so the write families read not_checked until a later
-- run completes.

-- write-class: connection_managed_roots config
CREATE TABLE public.connection_managed_roots (
  tenant_id uuid NOT NULL REFERENCES public.tenants (id),
  connection_id uuid NOT NULL,
  root_guid text NOT NULL
    CHECK (root_guid ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
      AND root_guid <> '00000000-0000-0000-0000-000000000000'),
  added_by text NOT NULL CHECK (added_by <> ''),
  added_at timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, connection_id, root_guid),
  FOREIGN KEY (tenant_id, connection_id) REFERENCES public.connections (tenant_id, id)
);

-- write-class: connection_managed_root_state config
CREATE TABLE public.connection_managed_root_state (
  tenant_id uuid NOT NULL REFERENCES public.tenants (id),
  connection_id uuid NOT NULL,
  roots_changed_at timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, connection_id),
  FOREIGN KEY (tenant_id, connection_id) REFERENCES public.connections (tenant_id, id)
);

ALTER TABLE public.connection_managed_roots ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.connection_managed_roots FORCE ROW LEVEL SECURITY;
CREATE POLICY connection_managed_roots_tenant ON public.connection_managed_roots
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
REVOKE UPDATE, TRUNCATE ON public.connection_managed_roots FROM activediq_app;

ALTER TABLE public.connection_managed_root_state ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.connection_managed_root_state FORCE ROW LEVEL SECURITY;
CREATE POLICY connection_managed_root_state_tenant ON public.connection_managed_root_state
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
REVOKE DELETE, TRUNCATE ON public.connection_managed_root_state FROM activediq_app;

COMMENT ON TABLE public.connection_managed_roots IS 'M2b-F11 managed roots of a connection (tenant table, RLS). Only internal/directory/connection references it in SQL.';
COMMENT ON TABLE public.connection_managed_root_state IS 'M2b-F11 time of the last managed-roots change (tenant table, RLS). Only internal/directory/connection references it in SQL.';
