//go:build windows

package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"

	"github.com/skenzeriq/activediq/internal/compose/config"
	"github.com/skenzeriq/activediq/internal/compose/server"
	"github.com/skenzeriq/activediq/internal/platform/svchost"
)

// run is the Windows entry: under the SCM the server role is the service (svchost); from a console it runs
// in the foreground for diagnosis.
func run(cfg config.Config) int {
	role := func(ctx context.Context) error { return server.Run(ctx, cfg, os.Getenv) }
	if svchost.IsService() {
		return svchost.Run(role)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := role(ctx); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}
