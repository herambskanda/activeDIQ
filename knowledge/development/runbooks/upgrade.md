---
title: Upgrading an existing install
status: draft
owner: devops-engineer
updated: 2026-12-01
---

# Upgrading an existing install

## Before you migrate

1. Stop the server.
2. Take a full database backup as a PostgreSQL superuser (tenant tables force row-level security), and keep the
   old program's installer or binary. This backup is the way back: see Rolling back.
   - The backup holds every tenant's data and the encrypted directory credentials. Store it where only the
     database administrators can read it.
   - **Never put the key material in the same backup set or location as the database backup**: not
     `ACTIVEDIQ_KEK_DIR` and not the file named by `ACTIVEDIQ_KEK_PASSPHRASE_FILE` (TM-TB5-T4,
     `architecture/keys-custody-design.md`). Whoever holds both can decrypt the directory credentials. Keep only
     the old program's installer or binary, never an archive of the install directory with its keys.
   - A restore needs the KEK that was in force when the backup was taken. Without it the encrypted directory
     credentials in the backup cannot be decrypted and must be re-entered.
3. Revoke the large-object functions (T-1352). Run this as a PostgreSQL superuser, connected to the activeDIQ
   database (not `postgres`: the revoke is per database). The migration role cannot do it. An install created
   before T-1352 has not had this step. It is safe to repeat.

```sql
DO $lo$
DECLARE f record;
BEGIN
  FOR f IN SELECT p.proname, pg_get_function_identity_arguments(p.oid) AS args FROM pg_proc p
    WHERE p.pronamespace = 'pg_catalog'::regnamespace AND (p.proname LIKE 'lo\_%' OR p.proname IN ('loread', 'lowrite'))
  LOOP
    EXECUTE format('REVOKE ALL ON FUNCTION pg_catalog.%I(%s) FROM PUBLIC', f.proname, f.args);
  END LOOP;
END
$lo$;
```

## Migrate and start

Run `activediq-server migrate` with `ACTIVEDIQ_MIGRATE_DSN` set to the migration (owner) role, then start the
new server. If `activediq_app` can still EXECUTE one of these functions, the preflight refuses before any
migration runs and names the function, and the role it comes through. The revoke above covers `PUBLIC` only: a
grant made directly to `activediq_app`, or to a role it is a member of, must be revoked too.

If the migrations were already applied and only the server refuses to start, run step 3 and start the new
server. No rollback is needed.

## Saved change-history reports are removed (migration 0130)

The upgrade removes all saved runs and exports of the five change-history reports (`usr-06`, `cmp-03`,
`grp-05`, `ctc-02`, `ou-02`), whoever ran them and whether or not they hold an old folder path, because older
results can show a folder path the reader may not see. Exports
still being made fail. The export files are deleted at the next daily retention pass. Run the report again to
get a new result. No `export expired` audit event is written for the exports the upgrade expires. Files already
downloaded or e-mailed cannot be recalled.

## One open undo per operation (migration 0131)

Migration 0131 builds a unique index over open undo operations. It refuses to run, and changes nothing, when
the database already holds two open undos of one operation: finish or cancel one of them, then migrate again.

## Rolling back

**Do not roll back only the program after migration 0112.** 0112 drops `inventory_group_members.via`, which
earlier programs read and write. There is no down migration, and the earlier program does not check for a newer
schema, so do not expect it to refuse to start. To go back, stop the server, restore the backup from step 2 and
run the old program against it. Everything written after the backup is lost. Otherwise, fix forward.
