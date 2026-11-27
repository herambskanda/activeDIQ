-- 0111_inventory_service_account_patterns: the tenant-editable logon-name pattern list of the
-- probable-service-account signal (T-1476; reports-2a spec 6.7). Owner: internal/directory/inventory.
-- A pattern is literal text matched case-insensitively anywhere in sAMAccountName (a % or _ in it is
-- an ordinary character); it is an independent leg of the signal (SPN, DONT_EXPIRE_PASSWORD or a pattern). The default list
-- is empty. The report compiler reads the list as a bound text[] input, never as SQL text.

-- write-class: inventory_service_account_patterns system
CREATE TABLE public.inventory_service_account_patterns (
  tenant_id uuid NOT NULL REFERENCES public.tenants (id),
  id uuid NOT NULL DEFAULT gen_random_uuid(),
  pattern text NOT NULL CHECK (char_length(pattern) BETWEEN 1 AND 256),
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, pattern)
);

ALTER TABLE public.inventory_service_account_patterns ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.inventory_service_account_patterns FORCE ROW LEVEL SECURITY;
CREATE POLICY inventory_service_account_patterns_tenant ON public.inventory_service_account_patterns
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

COMMENT ON TABLE public.inventory_service_account_patterns IS 'Tenant logon-name patterns for the probable-service-account signal (directory table, RLS). Only internal/directory/inventory references it in SQL.';
