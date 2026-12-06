-- T-1072 (DM-17.I4): a foreign security principal is resolved to an object of another connection by SID.
-- sid_key is a uuid digest of the SID: a GUID-typed column a report relation may project without
-- exposing the SID text (contract §3.3 allows no text through a relation the compiler does not scope
-- row by row), and equality on it is all the lookup needs. md5 is a key here, not a security control.
ALTER TABLE public.directory_objects ADD COLUMN sid_key uuid GENERATED ALWAYS AS (CASE WHEN sid IS NULL THEN NULL ELSE md5(sid)::uuid END) STORED;
-- The sid index leads with connection_id, which a cross-connection lookup cannot use.
CREATE INDEX directory_objects_by_sid_key ON public.directory_objects (tenant_id, sid_key) WHERE sid_key IS NOT NULL;
