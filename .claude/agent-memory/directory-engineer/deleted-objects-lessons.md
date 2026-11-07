---
name: deleted-objects-lessons
description: T-1735 - Deleted Objects descriptor read (b2) on Samba, R15 (b) findings, owner-reset plan, hand-edited pb.go
metadata:
  type: reference
---

- Samba (like Windows) gives BA only LC|RP on CN=Deleted Objects, so Administrator gets the entry back with NO nTSecurityDescriptor (INSUFFICIENT_RIGHTS path). To prove the positive read, seed `(A;;RC;;;BA)` via `docker exec $LAB_CONTAINER ldbmodify -H /var/lib/samba/private/sam.ldb --show-deleted` and restore the stock SD in t.Cleanup.
- `lab/.lab.env` is written early by `make lab-up`; the `dc-run-*` container is only the seeding step. The lab is usable once `<project>-dc-1` is healthy and the make process is gone.
- Pre-existing red, not ours: `rights` TestLabADBroadPrincipalExposure (COULD_NOT_VERIFY, same on main); `directory/inventory` needs Postgres (600 s timeout).
- verify.pb.go is hand-edited when adding an enum value: bump the enum's length varint in the raw descriptor, then `go test ./internal/proto/...`.
- OwnerResetWrite is deliberately a different type from DACLWrite (SD-R4a): the connector cannot send it; only the wizard plan emits it.
