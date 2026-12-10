// Command migration-parser is the parser process of the importer (ADR-0002 parser-process amendment). The
// server starts one per job inside its sandbox; it is not run by hand. It takes no argument, reads no
// configuration and talks only over standard input and output.
package main

import (
	"fmt"
	"os"

	"github.com/skenzeriq/activediq/internal/migrationparser"
)

func main() {
	// No format parser is registered yet: every job is answered with format_not_supported.
	if err := migrationparser.Serve(os.Stdin, os.Stdout, map[string]migrationparser.ParseFunc{}); err != nil {
		fmt.Fprintln(os.Stderr, "migration-parser:", err)
		os.Exit(1)
	}
}
