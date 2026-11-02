---
name: sync-cycles-lessons
description: T-1200 DM-26 SyncCycle writer — fitness traps (probeValues, securityDefiner registry), cause mapping, test tricks
metadata:
  type: project
---

- New append-only table with CHECKs: tenancy T4 probe-seed needs `probeValues` in `internal/platform/store/exempt/registry.json` per CHECK-constrained column; a SECURITY DEFINER function needs a `securityDefiner` entry there. Iterate: `make fitness-tenancy 2>&1 | grep "^T4 public"`.
- Append-only deletion = SECURITY DEFINER function owned by activediq_owner (precedent audit_wipe_retired_key); the owner can't CREATE ROLE, so no retention role. Run `make gen-modules` after adding a migration table.
- Prove "same transaction" by comparing `xmin::text` of the cycle, cursor and pass rows; order same-timestamp rows by `xmin::text::bigint`.
- Cause comes only from the connector ErrorCode in status details (`ConnectorError.Reason`); bare gRPC Unavailable may be the tunnel. Unmappable failure = no row (T-1305).
- Fake connector typed refusal: `status.WithDetails(&connectorv1.ConnectorError{...})`; keep a sentinel in the message to prove it never reaches errors, logs or rows.
- Engine.Cycles is a required port; DB-free memory test needs a no-op `memCycles`.
- Full sync suite with -race takes ~9 min on pg16+pg18; run it in the background.
- Review rejected UNREACHABLE_DC->H2: the code also means cancelled, DSA pin mismatch, identity unavailable; a one-DC reader never observes "all DCs". CauseOf maps it to nothing (T-1307 splits the code, T-1308 maps H1). Ask ad-expert before mapping any ErrorCode to a cause.
