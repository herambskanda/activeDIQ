# Platform audit chain: keep the checkpoint key fingerprint

The installation has its own audit chain (ADR-0009 section 6). An export of it proves only internal
consistency unless it is checked against a fingerprint that was kept away from the server.

## At install

1. Start the server and find the log line `server: platform audit chain ready`.
2. Copy `checkpoint_key_fingerprint` to a place that is not on the server (the fingerprint is public).

A fingerprint read from the server's log later is not a pin: whoever can rewrite the chain can rewrite
the log.

## When an export is checked

```
auditverify -bundle <bundle.json> -pin <fingerprint>
```

## If the server refuses to start with "its checkpoint key is missing"

The chain was signed but its key row is gone, usually after a partial restore. Restore
`platform_audit_checkpoint_key` from a backup. The server never creates a replacement key.
If no backup holds the key there is no recovery and the server will not start: back up
`platform_audit_checkpoint_key` with the database.
