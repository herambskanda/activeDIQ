-- 0137_workflow_definitions: WorkflowDefinition versions (DM-64; M2d-F1 S2). Owner:
-- internal/modules/workflow. The number is provisional until the slice lands.
--
--  * One row per version. Version 0 is the one draft of a definition; publishing turns that row into
--    version n. Requests pin (definition_id, version).
--  * A published version's content never changes: it can only be archived, and an archived one not at
--    all. Triggers hold this whoever holds the pen; only a draft can be deleted.
--  * At most one published version per definition, and no two published definitions share an order
--    (FR-07), also under concurrent publishes.
--  * body is the typed definition as JSON; it is never a filter string.

-- write-class: workflow_definitions config
CREATE TABLE public.workflow_definitions (
  tenant_id uuid NOT NULL REFERENCES public.tenants (id),
  definition_id uuid NOT NULL,
  version integer NOT NULL CHECK (version >= 0),
  state text NOT NULL CHECK (state IN ('draft', 'published', 'archived')),
  name text NOT NULL CHECK (length(name) <= 200),
  match_order integer NOT NULL CHECK (match_order >= 0),
  body jsonb NOT NULL CHECK (jsonb_typeof(body) = 'object' AND pg_column_size(body) <= 262144),
  -- Set by the publish review: the final stage can release a kernel hold.
  releases_holds boolean NOT NULL DEFAULT false,
  -- The draft's ETag.
  revision integer NOT NULL DEFAULT 1 CHECK (revision >= 1),
  updated_by text NOT NULL CHECK (updated_by <> '' AND length(updated_by) <= 200),
  updated_at timestamptz NOT NULL DEFAULT now(),
  published_by text CHECK (length(published_by) <= 200),
  published_at timestamptz,
  archived_by text CHECK (length(archived_by) <= 200),
  archived_at timestamptz,
  PRIMARY KEY (tenant_id, definition_id, version),
  CHECK ((state = 'draft') = (version = 0)),
  CHECK ((state = 'draft') = (published_at IS NULL)),
  CHECK ((state = 'archived') = (archived_at IS NOT NULL))
);

CREATE UNIQUE INDEX workflow_definitions_published ON public.workflow_definitions (tenant_id, definition_id)
  WHERE state = 'published';
CREATE UNIQUE INDEX workflow_definitions_order ON public.workflow_definitions (tenant_id, match_order)
  WHERE state = 'published';

CREATE FUNCTION public.workflow_definitions_immutable() RETURNS trigger
  LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
BEGIN
  IF OLD.state = 'draft' THEN
    IF NEW.state IN ('draft', 'published') AND NEW.tenant_id = OLD.tenant_id AND NEW.definition_id = OLD.definition_id THEN
      RETURN NEW;
    END IF;
  ELSIF OLD.state = 'published' AND NEW.state = 'archived'
    AND ROW(NEW.tenant_id, NEW.definition_id, NEW.version, NEW.name, NEW.match_order, NEW.body, NEW.releases_holds, NEW.published_by, NEW.published_at)
      IS NOT DISTINCT FROM
        ROW(OLD.tenant_id, OLD.definition_id, OLD.version, OLD.name, OLD.match_order, OLD.body, OLD.releases_holds, OLD.published_by, OLD.published_at) THEN
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'workflow_definitions: a published version is immutable' USING ERRCODE = 'AD403';
END $$;
CREATE TRIGGER workflow_definitions_immutable BEFORE UPDATE ON public.workflow_definitions
  FOR EACH ROW EXECUTE FUNCTION public.workflow_definitions_immutable();
ALTER TABLE public.workflow_definitions ENABLE ALWAYS TRIGGER workflow_definitions_immutable;

ALTER TABLE public.workflow_definitions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.workflow_definitions FORCE ROW LEVEL SECURITY;
CREATE POLICY workflow_definitions_tenant ON public.workflow_definitions
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
-- Versions are never deleted: Requests pin them. Only a draft, which nothing pins, can be.
CREATE FUNCTION public.workflow_definitions_keep_versions() RETURNS trigger
  LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
BEGIN
  IF OLD.state = 'draft' THEN
    RETURN OLD;
  END IF;
  RAISE EXCEPTION 'workflow_definitions: a published version is immutable' USING ERRCODE = 'AD403';
END $$;
CREATE TRIGGER workflow_definitions_keep_versions BEFORE DELETE ON public.workflow_definitions
  FOR EACH ROW EXECUTE FUNCTION public.workflow_definitions_keep_versions();
ALTER TABLE public.workflow_definitions ENABLE ALWAYS TRIGGER workflow_definitions_keep_versions;

COMMENT ON TABLE public.workflow_definitions IS 'Approval-workflow definition versions (tenant table, RLS). Published versions are immutable.';
