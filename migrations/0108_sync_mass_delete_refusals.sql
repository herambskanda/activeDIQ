-- 0108_sync_mass_delete_refusals: the reconcile mass-delete refusal and the operator's acknowledgement of
-- it (T-1298; T-1196's inventory.ErrMassDelete). Owner: internal/directory/sync.
--
--  * One row per refusal episode of one connection. A refusal that meets an open row of the same
--    connection refreshes its counts (state open); an acknowledgement turns open into acknowledged,
--    recording the operator's note and the human behind the request; the next reconcile that takes the
--    allowance turns it into consumed (spent by the reconcile that deletes or is refused
--    again; a lease or listing failure leaves it in force). The allowance is one-shot: a second
--    refusal inserts a new open row and needs a new note.
--  * allow_share is the largest delete share the one reconcile may use: the share the refused diff
--    needed (forest and every naming context) plus a margin, never above 1.
--  * The note is operator text, bounded; it is never a secret. The same note
--    and principal are written to the audit trail by the acknowledging Action.

-- write-class: sync_mass_delete_refusals config
CREATE TABLE public.sync_mass_delete_refusals (
  tenant_id uuid NOT NULL REFERENCES public.tenants (id),
  id uuid NOT NULL DEFAULT gen_random_uuid(),
  connection_id uuid NOT NULL,
  nc_guid text NOT NULL DEFAULT '' CHECK (nc_guid = '' OR nc_guid ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'),
  gone integer NOT NULL CHECK (gone > 0),
  considered integer NOT NULL CHECK (considered >= gone),
  share_limit double precision NOT NULL CHECK (share_limit > 0 AND share_limit <= 1),
  -- The smallest share that would have let the whole diff through (inventory.MassDeleteError.Needed).
  needed_share double precision NOT NULL CHECK (needed_share > 0 AND needed_share <= 1),
  state text NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'acknowledged', 'consumed')),
  refused_at timestamptz NOT NULL,
  note text CHECK (note IS NULL OR (length(btrim(note)) BETWEEN 1 AND 1000)),
  acknowledged_by text CHECK (acknowledged_by IS NULL OR acknowledged_by <> ''),
  acknowledged_at timestamptz,
  -- An acknowledgement lapses (sync.AllowanceTTL): a stale one never lifts the safety net.
  expires_at timestamptz,
  allow_share double precision CHECK (allow_share IS NULL OR (allow_share > 0 AND allow_share <= 1)),
  consumed_at timestamptz,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, connection_id) REFERENCES public.connections (tenant_id, id),
  CHECK ((state = 'open') = (note IS NULL AND acknowledged_by IS NULL AND acknowledged_at IS NULL AND allow_share IS NULL AND expires_at IS NULL)),
  CHECK ((state = 'open') OR expires_at IS NOT NULL),
  CHECK ((state = 'consumed') = (consumed_at IS NOT NULL))
);
-- At most one open or acknowledged (unspent) row per connection.
CREATE UNIQUE INDEX sync_mass_delete_refusals_unspent ON public.sync_mass_delete_refusals (tenant_id, connection_id) WHERE state <> 'consumed';

ALTER TABLE public.sync_mass_delete_refusals ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.sync_mass_delete_refusals FORCE ROW LEVEL SECURITY;
CREATE POLICY sync_mass_delete_refusals_tenant ON public.sync_mass_delete_refusals
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
REVOKE DELETE, TRUNCATE ON public.sync_mass_delete_refusals FROM activediq_app;

COMMENT ON TABLE public.sync_mass_delete_refusals IS 'Reconcile mass-delete refusals and their operator acknowledgements (tenant table, RLS, no delete). Only internal/directory/sync references it in SQL.';
