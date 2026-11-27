---
name: psc-visibility-lessons
description: T-1936 - Password Settings Container is invisible to svc-activediq; lab needs a delegated ACE incl. READ_CONTROL
metadata:
  type: project
---
The container is hidden from a non-admin bind (zero entries, no error), so `psoReadAt` never fires on the lab. Fix is in lab/seed/post-start.sh: `(A;;LCRPLORC;;;svc)`. Without RC the Tier-0 V7 check (container is C8) cannot read its DACL and refuses activation ("verify stream violates the contract: finding" - fingerprint-less could-not-verify finding is itself a mapper wart).
**How to apply:** QA's "visible via ldbsearch" was admin; test visibility as svc-activediq over LDAPS. Fresh lab-up is ~105 s, the usr-05 lab test needs the T-1480 commit 727eecb9e cherry-picked.
