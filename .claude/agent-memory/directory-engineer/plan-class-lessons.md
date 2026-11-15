---
name: plan-class-lessons
description: T-1642 PlanResponse.plan_class - gen recipe worked, deleteTx fake, guard needed in unit rig, lab-up 14 min
metadata:
  type: reference
---

- protoc-less regen (see replstatus-lessons) worked for write.pb.go: driver compiled common+tier0+write, only write.proto in FileToGenerate; diff was only the new field/enum.
- `deleteTx` gained `RecycleBinEnabled`; any new fake must implement it. A Plan unit test needs `r.prov.guard = &refuseDelete{}` or it is TIER0_REFUSED.
- Kind 3 class: bin read error => IRREVERSIBLE/recycle_bin_unknown (fail closed). `Tx.RecycleBinEnabled` reads configNC from rootDSE, then msDS-EnabledFeatureBL on the feature object; Samba has none => disabled. Existing `SessionObjects.RecycleBin` (restore) reads msDS-EnabledFeature on Partitions: two readers, same answer, not unified.
- `make lab-up` in a fresh worktree took 870 s this time; run it in the background at the start.
