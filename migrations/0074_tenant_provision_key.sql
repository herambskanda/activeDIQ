-- 0074_tenant_provision_key: the idempotency key of SaaS tenant provisioning (T-1490). Owner: internal/platform/tenant.
--
-- provision.NewTenant (capability tenant-provisioning) creates a tenant for a caller-supplied key, for example the
-- order or contract reference of the hosted cell, and answers the same tenant when it is called again with that
-- key. The key is NULL for the tenant FirstRun creates: a self-hosted install has no provisioning key. The unique
-- index is what makes two concurrent calls with one key create one tenant.

ALTER TABLE public.tenants ADD COLUMN provision_key text CHECK (provision_key <> '' AND length(provision_key) <= 200);

CREATE UNIQUE INDEX tenants_provision_key_uq ON public.tenants (provision_key) WHERE provision_key IS NOT NULL;

COMMENT ON COLUMN public.tenants.provision_key IS 'Idempotency key of tenant-provisioning (T-1490); NULL for the first-run tenant of a self-hosted install.';
