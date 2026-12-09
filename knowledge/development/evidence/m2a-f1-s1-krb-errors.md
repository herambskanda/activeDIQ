---
title: "Evidence: what go-krb5 returns for a refused keytab (M2a-F1 S1 spike)"
date: 2026-12-09
updated: 2026-12-09
status: draft
owner: directory-engineer
ticket: M2a-F1 S1
---

# What go-krb5 returns for a refused keytab

Pinned library: `github.com/go-krb5/krb5 v0.1.1-0.20260926041222-f89757a5d4ed`. Lab: Samba AD DC
(`make lab-up`), keytab bind through `ad.Open` (SASL GSSAPI over LDAPS). Raw run:
`workflow/logs/m2a-f1-s1-labspike4.log`. No principal, realm, key or host appears below: only numeric
KDC codes and the library's fixed wording.

## Finding 1: the typed KRB-ERROR does not survive

`client.ASExchange` re-wraps a KDC KRB-ERROR with `krberror.Errorf`, which formats it with `%s`. `Krberror`
has no `Unwrap`, so `errors.As(err, &messages.KRBError{})` fails on the error that reaches
`conn.GSSAPIBind`. The code is only in the text, as `KRB Error: (24) KDC_ERR_PREAUTH_FAILED ...` (or
`KRB Error: Unknown ErrorCode N` for a code the library does not list). `ad.krbErrorCode` reads the typed
value where it exists and otherwise the first `KRB Error:` match (the KDC's own e-text follows it). The
library also appends the principal and SPN to the text, so the connector never returns the library text:
it returns a fixed `Detail` with at most the numeric code.

## Per case, on Samba

| Case | go-krb5 error (shape) | KDC code | Connector result |
| --- | --- | --- | --- |
| Wrong key (key bytes differ) | `KDC_Error ... KRB Error: (24) KDC_ERR_PREAUTH_FAILED` after the pre-auth retry | 24 | refused, `kdc code 24` |
| Unknown principal | `KDC_Error ... KRB Error: (6) KDC_ERR_C_PRINCIPAL_UNKNOWN` | 6 | refused, `kdc code 6` |
| Wrong kvno (right key, other kvno in the keytab) | `AS_REP is not valid or client password/keytab incorrect < ... matching key not found in keytab` | none: raised client-side after the KDC accepted the pre-auth | transient: backoff, never latches (`reply not decryptable`) |
| KDC down (nothing listening) | `communication error with KDC via TCP: ...` | none | `gssapi handshake failed`: neither refused nor unclassified |
| Clock skew | not reproducible on Samba (no clock control in the lab). A fake KDC answering `KRB_AP_ERR_SKEW` (37) is covered by `TestHandshakeClassifiesKDCError`. | 37 | transient: neither refused nor unclassified |

The wrong-kvno row is transient (orchestrator decision, 2026-12-09): the KDC did not count a failed
pre-authentication, and a key rotation or replication lag gives the same text with a correct keytab, so it
backs off and never latches. KDC codes 24 and 6 still latch.

## Corrections to the plan table (decision 2)

The plan listed code numbers from memory; the pinned library constants (`iana/errorcode/constants.go`) give:

- C_OLD_MAST_KVNO is **4**, not 10 (10 is KDC_ERR_CANNOT_POSTDATE).
- SVC_UNAVAILABLE is **29**; 20 is KDC_ERR_TGT_REVOKED, so it is not in the transient list.

## Pinning

- `TestLabKeytabWrongKeyIsRefused`, `TestLabKeytabUnknownPrincipalIsRefused`, `TestLabKeytabWrongKvnoIsTransient`
  and `TestLabKDCDownIsNeitherRefusedNorUnclassified` (build tag `lab`) fail when a library bump changes any row.
- `TestKRBErrorCodeExtraction` and `TestReplyNotDecryptableIsTransient` pin the text formats without a lab.
