// Command connector is the connector process. It loads configuration and runs its own role package. It
// has one administrative subcommand, run as the connector's service identity:
//
//	connector enrol <server-host:port> <sha256:pin> [token-file]
//
// The single-use token is read from standard input, or from token-file (readable by that identity
// only). It never appears in argv, an environment variable or a log.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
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
	if len(os.Args) > 1 {
		if os.Args[1] != "enrol" {
			fmt.Fprintln(os.Stderr, "connector: unknown command; the only command is `enrol`")
			os.Exit(2)
		}
		os.Exit(enrol(os.Args[2:], os.Getenv, os.Stdin, os.Stderr))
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

func enrol(args []string, getenv func(string) string, in io.Reader, errw io.Writer) int {
	if len(args) != 2 && len(args) != 3 {
		fmt.Fprintln(errw, "usage: connector enrol <server-host:port> <sha256:pin> [token-file]   (token on stdin without token-file)")
		return 2
	}
	cfg, err := config.Load(getenv)
	if err != nil {
		fmt.Fprintln(errw, "connector:", err)
		return 2
	}
	file := ""
	if len(args) == 3 {
		file = args[2]
	}
	tok, err := connector.ReadEnrolToken(in, file)
	if err != nil {
		fmt.Fprintln(errw, "connector:", err)
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := connector.Enrol(ctx, cfg, args[0], args[1], tok); err != nil {
		fmt.Fprintln(errw, "connector: enrolment failed:", err)
		return 1
	}
	fmt.Fprintln(errw, "connector: enrolled")
	return 0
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
