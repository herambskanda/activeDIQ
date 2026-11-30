T-0447 QA, build af6be16a6, own run on Samba lab (small tier).
AC1: ac1-lab-e2e.txt — go test -tags lab -run TestLabDirectoryReadsOverTheSharedFleetHub ./internal/compose/server: PASS pg16 + pg18 (AC1, AC2 cross-tenant refusal with zero Reads, unbound fail-closed).
Static: connector.Run (cmd/connector/main.go:27 -> connector.go:64) mounts tunnelbind.TunnelBinding; server.go:99 client.NewTunnelSource. go build ./..., go vet -tags lab compose/..., go test compose/connector ok.
