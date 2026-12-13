# M2a-F1 S4 (production re-dial wiring)

- go-ldap `TLSConnectionState` type-asserts the conn to `*tls.Conn`: never wrap a TLS conn before `ldap.NewConn`
  (it broke every Kerberos bind under CloseOnTimeout). Wrap the raw TCP conn under TLS and disarm after the handshake.
- A real Kerberos refusal needs no container: `adtest.NewKDC` + a TLS listener drives `ad.Open` end to end.
  One refused bind is 2 AS-REQs (code 24), an unlisted code is 1.
- Per-DC reads run in parallel: a latch alone lets several stale binds through. Serialise binds (`ad.Config.BindGate`).
