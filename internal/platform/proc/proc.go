// Package proc is the only home of process APIs (safe-primitives §6.3, FF-SP1): no other product package
// imports os/exec or creates a process. What it can start is a closed set, never a command a caller
// composes: no shell, a constant argv, an environment built here.
//
// Built so far: the migration importer's confined parser (ADR-0002 parser-process amendment). StartParser
// is called only by migration/parserhost (fitness-migration-parser MP3). The §6.3 Run API (BinaryID
// manifest, typed Arg) arrives with its first caller.
//
// Linux: a cgroup v2 group per child (parser_linux.go) and the launcher stage (stage_linux.go), which
// puts it in new user, pid, network, mount, IPC and UTS namespaces. Windows: a Job Object and an
// AppContainer token (parser_windows.go), which confine the child from outside at its creation, so there
// Stage does nothing.
package proc

import (
	"errors"
	"io"
	"path/filepath"
	"runtime"
	"strings"
	"unicode"
)

// stageArg, as the first argument, selects the launcher stage; the second is the parser binary's path.
const stageArg = "activediq-confine"

// ParserBinaryName is the file name of the parser binary, shipped next to the server binary. It is the
// only file name StartParser and Stage execute.
func ParserBinaryName() string {
	if runtime.GOOS == "windows" {
		return "activediq-migration-parser.exe"
	}
	return "activediq-migration-parser"
}

// ErrNotParserBinary: the path is not one StartParser and Stage execute.
var ErrNotParserBinary = errors.New("proc: not a clean, local absolute path to the parser binary")

// parserBinary accepts only a clean absolute local path (no traversal, no UNC share, no control
// character) whose file name is the parser's.
func parserBinary(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path && filepath.Base(path) == ParserBinaryName() &&
		!strings.HasPrefix(path, `\\`) && !strings.HasPrefix(path, "//") &&
		!strings.ContainsFunc(path, unicode.IsControl)
}

// ParserLimits are the limits the OS enforces on one parser process. All are required.
type ParserLimits struct {
	MemoryBytes int64
	CPUs        int
	// PIDs is the thread and process cap (Linux). Windows allows one process.
	PIDs int
}

// Hit is the limit the OS reports as having ended a parser.
type Hit int

// The limits the OS can report.
const (
	HitNone Hit = iota
	HitMemory
	HitProcesses
)

// Parser is one confined parser process.
type Parser interface {
	Stdin() io.WriteCloser
	Stdout() io.Reader
	// Kill ends the process and everything it started. It is safe to call at any time and repeatedly.
	Kill()
	// Finish kills what is left, reaps the process and removes the group. It returns whether the process
	// exited with status 0 and the limit the OS reports as hit. Standard error is complete when it returns.
	Finish() (clean bool, hit Hit, err error)
}

// StartParser starts the parser binary at path, confined and limited. Every limit and isolation step is
// applied or nothing starts. Standard error goes to stderr, which should bound what it keeps.
func StartParser(path string, l ParserLimits, stderr io.Writer) (Parser, error) {
	if !parserBinary(path) {
		return nil, ErrNotParserBinary
	}
	if l.MemoryBytes <= 0 || l.CPUs <= 0 || l.PIDs <= 0 || stderr == nil {
		return nil, errors.New("proc: every parser limit and a diagnostic writer are required")
	}
	return startParser(path, l, stderr)
}
