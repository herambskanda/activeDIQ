---
title: What a host must allow for the importer's parser sandbox
date: 2026-12-10
updated: 2026-12-10
ticket: M2c-F5
status: draft
owner: backend-engineer
---

# Importer parser sandbox: deployment settings

The importer parses every uploaded file in `activediq-migration-parser`, a separate process that
must sit next to the server binary (the OCI image ships both). The sandbox is all or nothing: when
any step cannot be applied, nothing of a file is read. The server tries the sandbox once when it starts:
when that fails, and always on Windows, it logs `migration: the importer is off on this host` with the
reason and refuses every upload as "importer not enabled". Existing jobs are still swept and can be
aborted. Restart the server after changing a setting below. The rest of the product is unaffected.

## What Linux must allow

| Need | Why | systemd host |
| --- | --- | --- |
| cgroup v2, with the server's group delegated to it and no other process in that group | memory, pids and CPU limits and `cgroup.kill` per parse | `Delegate=yes` on the server's unit |
| Unprivileged user namespaces (with mount, pid and network namespaces) | the parser has no network and sees only its own binary | On Ubuntu 23.10 and later AppArmor restricts them: the server binary needs a profile that grants `userns` ([Ubuntu](https://ubuntu.com/blog/ubuntu-23-10-restricted-unprivileged-user-namespaces)) |
| `/proc/sys` writable inside the new user namespace | the child sets `user.max_user_namespaces`, `max_mnt_namespaces` and `max_cgroup_namespaces` to 0 | Do not set `ProtectKernelTunables=yes` on the unit `[UNVERIFIED]` |

```ini
[Service]
Delegate=yes
```

AppArmor profile, for the install path in use `[UNVERIFIED]`:

```
abi <abi/4.0>,
include <tunables/global>
profile activediq-server /opt/activediq/activediq-server flags=(unconfined) {
  userns,
}
```

## Deployments that refuse the importer today

- **The linux-oci image as shipped and hardened** (`--cap-drop ALL`, `no-new-privileges`,
  `--read-only`, the runtime's default seccomp profile and read-only `/proc/sys` and
  `/sys/fs/cgroup`). We ship no Compose settings that open these: which minimum set works has not
  been established.
- **Windows**: the AppContainer and Job Object isolation has never run on a Windows host, and the
  server MSI does not carry the parser binary yet.

## What has been proven

`make test-parser-sandbox` proves the sandbox as root in a privileged container. It has **not**
been proven for an unprivileged service user under systemd; the settings above are what the code
asks the kernel for, not a tested unit file.
