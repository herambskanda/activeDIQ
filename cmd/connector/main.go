// Command connector is the connector process. It loads configuration and runs its own role package.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"

	"github.com/skenzeriq/activediq/internal/compose/config"
	"github.com/skenzeriq/activediq/internal/compose/connector"
	"github.com/skenzeriq/activediq/internal/platform/prochardening"
)

func main() {
	if err := prochardening.Apply(os.Getenv); err != nil {
		fmt.Fprintln(os.Stderr, "connector:", err)
		os.Exit(2)
	}
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		fmt.Fprintln(os.Stderr, "connector:", err)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := connector.Run(ctx, cfg); err != nil {
		fmt.Fprintln(os.Stderr, "connector:", err)
		os.Exit(exitCode(err))
	}
}

// exitConfig is EX_CONFIG (sysexits.h): the configuration or credential must change before another
// start can work. A supervisor is told not to restart on it (systemd RestartPreventExitStatus=78).
const exitConfig = 78

// exitCode maps a Run error to the process exit code: 78 when the DC refused the credential (now or at
// an earlier start with the same files) or the refusal mark cannot be trusted, 1 otherwise.
func exitCode(err error) int {
	if errors.Is(err, connector.ErrCredentialRefused) || errors.Is(err, connector.ErrRefusedMarkUnsafe) {
		return exitConfig
	}
	return 1
}
