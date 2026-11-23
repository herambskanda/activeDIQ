-- 0103_sync_cursors_full_read_dsa: the DC a full read was served by (T-1482, under T-1196).
--
-- Reconcile lists each naming context pinned to the DSA the full read used, so a DC that has not yet
-- replicated an object created and read since cannot make that live row look gone. The GUID is written by
-- CompleteScan in the transaction that stores the read's last batch. Unlike issuing_dsa_guid it does not
-- depend on a cookie: a scoped-search full read has none (connector contract §6.1).
ALTER TABLE public.sync_cursors ADD COLUMN full_read_dsa_guid uuid;

COMMENT ON COLUMN public.sync_cursors.full_read_dsa_guid IS 'objectGUID of the DC (DSA) that served the last completed full read; the reconcile listing is pinned to it. Null until a full read recorded one.';
