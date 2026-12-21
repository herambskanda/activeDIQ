package connections_test

import (
	"bytes"
	"context"
	"log"
	"log/slog"
	"strings"
	"testing"
)

// M2a-F3 A7: the connector token never appears in logs, on issue, on a replay or when issuing fails.
func TestTokenNotLogged(t *testing.T) {
	var logs bytes.Buffer // slog handlers serialise their writes; requests here are sequential
	old, out, flags := slog.Default(), log.Writer(), log.Flags()
	// Set before the environment is built: the API host takes slog.Default() at Build.
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() {
		slog.SetDefault(old)
		log.SetOutput(out)
		log.SetFlags(flags)
	})
	routesRun(t, func(t *testing.T, e *routesEnv) {
		id := e.create(t, 1)
		path := "/" + id + "/connector-token"
		tok := e.do(t, "POST", path, routesKey(2), "").want(t, 201).str("token")
		if !strings.HasPrefix(tok, "enr1.") {
			t.Fatal("no token was issued")
		}
		e.do(t, "POST", path, routesKey(2), "").want(t, 409)
		if err := e.d.ExecOwner(context.Background(), `REVOKE INSERT ON public.connector_bindings FROM activediq_app`); err != nil {
			t.Fatal(err)
		}
		before := logs.Len()
		e.do(t, "POST", path, routesKey(3), "").want(t, 500)
		if logs.Len() == before {
			t.Fatal("the failed issue logged nothing: this test is not reading the server's log")
		}
		// The failed request's token was never answered, so the prefix is what can be looked for.
		secret := tok[strings.LastIndex(tok, ".")+1:]
		if s := logs.String(); strings.Contains(s, secret) || strings.Contains(s, "enr1.") {
			t.Fatal("a connector token is in the log")
		}
	})
}
