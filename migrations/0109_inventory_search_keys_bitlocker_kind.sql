-- 0104 (T-1931): the BitLocker key-ID search key kind (ADR-0011 rule 9).
--   key_kind  16 bitlocker_key_id  the 8 hex characters of an msFVE-RecoveryInformation child's GUID
-- It is the only gated kind: a search reads it only with a read scope for bitlocker.key.read. The row holds
-- the key ID, never a recovery password. Derived data like the rest of the table.

ALTER TABLE public.inventory_search_keys DROP CONSTRAINT inventory_search_keys_key_kind_check;
ALTER TABLE public.inventory_search_keys ADD CONSTRAINT inventory_search_keys_key_kind_check CHECK (key_kind BETWEEN 1 AND 16);
