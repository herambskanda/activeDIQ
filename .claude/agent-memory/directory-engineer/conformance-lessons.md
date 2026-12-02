---
name: conformance-lessons
description: T-1463 P3 conformance suite - target layout, tunnel drops ConnectorError detail, lab recipe, deferralRepo fixture trap
metadata:
  type: project
---

- Cases drive `v1.ConnectorClient` only; targets live in `internal/compose/connector/conformance_lab_test.go` (RunWith/OpenBackend are export_test seams, so targets cannot sit in the conformance pkg). Remote = real gateway + `tunnelclient.Run` + `Hub.Conn`, state built with fleettest PKI (Endpoint host must be `localhost`).
- The fleet tunnel (CallClose) carries code + fixed text only: `ConnectorError` detail never arrives remote (T-2612). Cases fall back to gRPC status via `Target.CarriesErrorDetail()`; `TestConformanceRemoteTunnelDropsTheErrorDetail` flips when fixed.
- `refusal.grpcCode` maps DIRECTORY_IDENTITY_MISMATCH to InvalidArgument, contract §7 says FailedPrecondition (T-2613).
- CC-DESC-05: take the DC away with a cuttable TCP proxy as the connector's `servers`; cut BEFORE first Describe for UNREACHABLE_DC, AFTER one for the cached UNAVAILABLE answer. The connector must start with a live DC (OpenBackend dials).
- Lab: `make lab-up` took ~7 min under host load; per-run service account via docker exec samba-tool (constant script).
- Never run bare `git stash` to "check baseline": it stashes your work in the shared stack (restore by SHA with `git stash apply`).
- `deferralRepo` in tools/fitness/profiles/check_test.go now blanks the row's command first; a row that landed its check no longer breaks fixtures.
