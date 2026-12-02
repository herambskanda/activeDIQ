---
name: deleted-objects-lessons
description: T-1735 - Deleted Objects descriptor read (b2) on Samba, R15 (b) findings, owner-reset plan, gen-proto, scope table
metadata:
  type: reference
---

- Samba (like Windows) gives BA only LC|RP on CN=Deleted Objects, so Administrator gets the entry back with NO nTSecurityDescriptor (INSUFFICIENT_RIGHTS path). To prove the positive read, seed `(A;;RC;;;BA)` via `docker exec $LAB_CONTAINER ldbmodify -H /var/lib/samba/private/sam.ldb --show-deleted` and restore the stock SD in t.Cleanup.
- `lab/.lab.env` is written early by `make lab-up`; the `dc-run-*` container is only the seeding step. The lab is usable once `<project>-dc-1` is healthy and the make process is gone.
- Pre-existing red, not ours: `rights` TestLabADBroadPrincipalExposure (COULD_NOT_VERIFY, same on main); `directory/inventory` needs Postgres (600 s timeout).
- Generated code is never hand-edited: after adding a proto enum value run `make gen-proto` (go run ./tools/gen/proto) and commit; `go run ./tools/gen/proto -check` is a CI gate (reviewer rejected a hand-edit, T-1735).
- Escape-control OIDs (show-deleted ...) live only in internal/connector/ad/scope (leaf package, named-operation table; safeprim escape-control-oid). ad imports scope, never the reverse.
- OwnerResetWrite is deliberately a different type from DACLWrite (SD-R4a): the connector cannot send it; only the wizard plan emits it.
