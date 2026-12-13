-- 0129_inventory_tree_indexes: the two indexes of the AD Explorer tree reads (ADM-004, spec
-- ad-explorer-read-api §5, T-2101). Owner: internal/directory/inventory.
--
-- The expressions are the ones reportsql.CompileTree writes: a change to its container class list needs
-- a new migration, and Test_CompileTree_work_is_bounded reads the plans on the migrated schema.

-- Children, keyset order: containers first, then lower(rdn), then object_guid.
CREATE INDEX directory_objects_by_tree ON public.directory_objects
  (tenant_id, connection_id, parent_guid,
   (lower(object_class) NOT IN ('builtindomain', 'container', 'domaindns', 'infrastructureupdate', 'lostandfound', 'msds-quotacontainer', 'organizationalunit')),
   (lower(rdn) COLLATE "C"), object_guid)
  WHERE state = 'live' AND parent_guid IS NOT NULL;

-- Roots: live AD containers only, in the statement's order, so LIMIT stops the scan early.
CREATE INDEX directory_objects_tree_roots ON public.directory_objects
  (tenant_id, connection_id, (lower(rdn) COLLATE "C"), object_guid)
  WHERE state = 'live' AND nc_guid IS NOT NULL
    AND lower(object_class) IN ('builtindomain', 'container', 'domaindns', 'infrastructureupdate', 'lostandfound', 'msds-quotacontainer', 'organizationalunit');
