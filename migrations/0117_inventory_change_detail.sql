-- 0117_inventory_change_detail: the data behind the change-history row detail read (T-2591 for T-2551;
-- reports module doc §3.3b). Owner: internal/directory/inventory.
--
--  * directory_object_changes.change_kind gains credential, permissions and unknown. A credential or
--    permission attribute is no longer an ordinary edit: a change to one is its own row of that kind
--    (names only, DM-18.I4). unknown is a change the history cannot classify (for example pwdLastSet
--    when one side of the diff never read it), never a guess.
--  * directory_object_changes.operation_id / operation_principal link a change made by activeDIQ itself
--    to the operation and the requesting principal behind it. NULL on both is a native change: the actor
--    is notRecorded (DM-18.I3), never "unknown user". The link is made at write time from
--    inventory_operation_effects and is never changed afterwards (append-only).
--  * inventory_operation_effects: what an activeDIQ operation wrote to which directory object and when
--    its write began. Recorded by the operation runner after a step is applied (Writer.RecordEffect).
--    attributes holds attribute NAMES, lower case (a secret value is mapped to the attribute it moves, pwdLastSet),
--    plus the token @deleted for a delete. expected holds the non-secret VALUES the operation wrote, per
--    attribute; member_adds / member_removes the member GUIDs it added or removed. A change is linked only
--    when what the sync observed MATCHES what the operation wrote: every attribute it touched is in the
--    effect and its observed value equals the written value (pwdLastSet: the observed time falls in the
--    step's write window), and a member change only when that member is one the effect added or removed.
--    A native change in the same interval is therefore never credited to activeDIQ (it stays notRecorded).
--  * directory_object_member_changes: each member add or remove of a group change, by member object
--    GUID, against the change row. No name is stored: a viewer reads the member's CURRENT row through
--    the scope anchor, so a member outside the viewer's scope is counted and never named. There is no
--    foreign key to directory_objects: a member in a domain outside the inventory has no row and is
--    out of scope by definition.
--    Both new tables are append-only (the runtime role can neither update nor delete) and carry
--    tenant_id with the one fail-closed FORCE RLS policy.

ALTER TABLE public.directory_object_changes DROP CONSTRAINT directory_object_changes_change_kind_check;
ALTER TABLE public.directory_object_changes ADD CONSTRAINT directory_object_changes_change_kind_check
  CHECK (change_kind IN ('created', 'edited', 'moved', 'renamed', 'deleted', 'credential', 'permissions', 'unknown'));
ALTER TABLE public.directory_object_changes
  ADD COLUMN operation_id uuid,
  ADD COLUMN operation_principal text CHECK (length(operation_principal) BETWEEN 1 AND 256),
  ADD CONSTRAINT directory_object_changes_operation_pair CHECK ((operation_id IS NULL) = (operation_principal IS NULL)),
  ADD CONSTRAINT directory_object_changes_class_attrs CHECK (change_kind NOT IN ('credential', 'permissions', 'unknown') OR cardinality(attributes_changed) > 0);

-- write-class: inventory_operation_effects system
CREATE TABLE public.inventory_operation_effects (
  tenant_id uuid NOT NULL REFERENCES public.tenants (id),
  connection_id uuid NOT NULL,
  object_guid uuid NOT NULL,
  operation_id uuid NOT NULL,
  principal text NOT NULL CHECK (length(principal) BETWEEN 1 AND 256),
  attributes text[] NOT NULL CHECK (cardinality(attributes) BETWEEN 1 AND 256),
  expected jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(expected) = 'object'),
  member_adds uuid[] NOT NULL DEFAULT '{}',
  member_removes uuid[] NOT NULL DEFAULT '{}',
  applied_at timestamptz NOT NULL,
  window_end timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, operation_id, connection_id, object_guid, applied_at),
  FOREIGN KEY (tenant_id, connection_id) REFERENCES public.connections (tenant_id, id)
);
CREATE INDEX inventory_operation_effects_by_object ON public.inventory_operation_effects (tenant_id, connection_id, object_guid, applied_at DESC);

-- write-class: directory_object_member_changes system
CREATE TABLE public.directory_object_member_changes (
  tenant_id uuid NOT NULL REFERENCES public.tenants (id),
  connection_id uuid NOT NULL,
  change_id uuid NOT NULL,
  group_guid uuid NOT NULL,
  member_guid uuid NOT NULL,
  action text NOT NULL CHECK (action IN ('add', 'remove')),
  observed_at timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, change_id, member_guid, action),
  FOREIGN KEY (tenant_id, change_id) REFERENCES public.directory_object_changes (tenant_id, change_id),
  FOREIGN KEY (tenant_id, connection_id) REFERENCES public.connections (tenant_id, id)
);
CREATE INDEX directory_object_member_changes_by_member ON public.directory_object_member_changes (tenant_id, connection_id, member_guid);

ALTER TABLE public.inventory_operation_effects ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.inventory_operation_effects FORCE ROW LEVEL SECURITY;
CREATE POLICY inventory_operation_effects_tenant ON public.inventory_operation_effects
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
ALTER TABLE public.directory_object_member_changes ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.directory_object_member_changes FORCE ROW LEVEL SECURITY;
CREATE POLICY directory_object_member_changes_tenant ON public.directory_object_member_changes
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

REVOKE UPDATE, DELETE, TRUNCATE ON public.inventory_operation_effects FROM activediq_app;
REVOKE UPDATE, DELETE, TRUNCATE ON public.directory_object_member_changes FROM activediq_app;

-- A value in comparable form: a sorted array of its text values (a scalar is a one-element array, absent
-- or null is empty), so a written value and an observed one compare equal exactly when they hold the same values.
CREATE FUNCTION public.inventory_norm(v jsonb) RETURNS jsonb LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE WHEN v IS NULL OR jsonb_typeof(v) = 'null' THEN '[]'::jsonb
              WHEN jsonb_typeof(v) = 'array' THEN COALESCE((SELECT jsonb_agg(x ORDER BY x) FROM jsonb_array_elements_text(v) x), '[]'::jsonb)
              ELSE jsonb_build_array(v #>> '{}') END
$$;

-- The operation that made a change, if any: the latest effect on the object written inside the
-- observation interval (p_since, p_until] that explains EVERY attribute of the change. An attribute is
-- explained when the effect names it and the observed value (p_observed: lower-case name -> value) equals
-- what the operation wrote (effect.expected); pwdLastSet is explained when the observed time (p_pwd) lies
-- in the step's write window, plus 60 s of clock skew. A change the effect does not explain stays unlinked.
-- Not SECURITY DEFINER: the caller's RLS applies.
CREATE FUNCTION public.inventory_operation_link(p_connection uuid, p_object uuid, p_since timestamptz, p_until timestamptz, p_kind text, p_attrs text[],
  p_observed jsonb, p_pwd timestamptz)
RETURNS TABLE (operation_id uuid, principal text) LANGUAGE plpgsql STABLE AS $$
BEGIN
  RETURN QUERY
  SELECT e.operation_id, e.principal FROM public.inventory_operation_effects e
  WHERE e.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
    AND e.connection_id = p_connection AND e.object_guid = p_object
    AND e.applied_at > p_since AND e.applied_at <= p_until
    AND CASE WHEN p_kind = 'deleted' THEN e.attributes @> ARRAY['@deleted']
             WHEN p_kind IN ('edited', 'credential', 'permissions') THEN cardinality(p_attrs) > 0 AND NOT EXISTS (
               SELECT 1 FROM unnest(p_attrs) a0, LATERAL (SELECT lower(a0) AS a) l
               WHERE NOT (e.attributes @> ARRAY[l.a] AND CASE
                 WHEN l.a = 'pwdlastset' THEN p_pwd IS NOT NULL AND p_pwd >= e.applied_at - interval '60 seconds' AND p_pwd <= e.window_end + interval '60 seconds'
                 ELSE e.expected ? l.a AND public.inventory_norm(p_observed -> l.a) = public.inventory_norm(e.expected -> l.a) END))
             ELSE false END
  ORDER BY e.applied_at DESC, e.operation_id
  LIMIT 1;
END $$;

-- The operation that added or removed one member of a group, if any: the latest effect on the group inside
-- the interval whose member_adds / member_removes names this member for this side.
CREATE FUNCTION public.inventory_member_link(p_connection uuid, p_group uuid, p_member uuid, p_action text, p_since timestamptz, p_until timestamptz)
RETURNS TABLE (operation_id uuid, principal text) LANGUAGE plpgsql STABLE AS $$
BEGIN
  RETURN QUERY
  SELECT e.operation_id, e.principal FROM public.inventory_operation_effects e
  WHERE e.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
    AND e.connection_id = p_connection AND e.object_guid = p_group
    AND e.applied_at > p_since AND e.applied_at <= p_until
    AND CASE WHEN p_action = 'add' THEN e.member_adds @> ARRAY[p_member] ELSE e.member_removes @> ARRAY[p_member] END
  ORDER BY e.applied_at DESC, e.operation_id
  LIMIT 1;
END $$;

COMMENT ON TABLE public.inventory_operation_effects IS 'What an activeDIQ operation wrote to which directory object, to link observed changes to their operation (directory table, RLS, append-only). Only internal/directory/inventory references it in SQL.';
COMMENT ON TABLE public.directory_object_member_changes IS 'Each member add or remove of an observed group change, by member GUID, no names (directory table, RLS, append-only). Only internal/directory/inventory references it in SQL.';
