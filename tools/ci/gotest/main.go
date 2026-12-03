// Command gotest is the gate's Go test runner (T-1615). It does two things `go test -p 3 ./...` could not:
//
//  1. It sets -p to the cores this machine really has, minus headroom for the dispatcher's concurrent
//     agent workers (ACTIVEDIQ_CI_HEADROOM, default 3; see Parallelism), instead of a fixed 3.
//  2. It starts one PostgreSQL server per version for the whole run and points every test package at it
//     (storetest.StartShared). Each test gets its own database in that server, so parallel packages share
//     one server but never data, and no package pays for its own container start.
//
// Usage: go run ./tools/ci/gotest [go test arguments...]   (default: ./...)
//        go run ./tools/ci/gotest -- command args...       (wrapped runner; LIGHT_REST_P = -p)
// -p, -count and -timeout may be passed explicitly; -p given on the command line wins.
package main

import (
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

const defaultHeadroom = 3

// Parallelism returns the -p value: cores minus headroom, never below 1. headroomEnv is the raw value of
// ACTIVEDIQ_CI_HEADROOM ("" for the default); a malformed or negative value is an error, not a silent default.
func Parallelism(cores int, headroomEnv string) (int, error) {
	headroom := defaultHeadroom
	if headroomEnv != "" {
		h, err := strconv.Atoi(strings.TrimSpace(headroomEnv))
		if err != nil || h < 0 {
			return 0, fmt.Errorf("ACTIVEDIQ_CI_HEADROOM=%q: want a non-negative integer", headroomEnv)
		}
		headroom = h
	}
	p := cores - headroom
	if p < 1 {
		p = 1
	}
	return p, nil
}

// hasFlag reports whether args already carry the go test flag name (-name, -name=v, --name).
func hasFlag(args []string, name string) bool {
	for _, a := range args {
		a = strings.TrimLeft(a, "-")
		if a == name || strings.HasPrefix(a, name+"=") {
			return true
		}
	}
	return false
}

// buildArgs assembles the go test command line.
func buildArgs(user []string, p int) []string {
	args := []string{"test"}
	if !hasFlag(user, "count") {
		args = append(args, "-count=1")
	}
	if !hasFlag(user, "p") {
		args = append(args, "-p", strconv.Itoa(p))
	}
	if !hasFlag(user, "timeout") {
		args = append(args, "-timeout", "45m")
	}
	if len(user) == 0 {
		user = []string{"./..."}
	}
	return append(args, user...)
}

func main() { os.Exit(run(os.Args[1:])) }

func run(user []string) int {
	p, err := Parallelism(runtime.GOMAXPROCS(0), os.Getenv("ACTIVEDIQ_CI_HEADROOM"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "gotest:", err)
		return 2
	}
	env := os.Environ()
	// A shared server is started only when the caller did not supply its own and Docker answers; with no
	// Docker the PostgreSQL tests skip locally and fail under CI, exactly as before.
	if !hasSharedEnv(env) {
		ss, err := storetest.StartShared(storetest.Versions())
		switch {
		case err == nil:
			defer ss.Stop()
			env = append(env, ss.Env()...)
			fmt.Fprintf(os.Stderr, "gotest: shared PostgreSQL %s started; one database per test\n", strings.Join(storetest.Versions(), ", "))
		case os.Getenv("CI") != "":
			fmt.Fprintln(os.Stderr, "gotest:", err, "(CI is set: the gate cannot run PostgreSQL tests)")
			return 1
		default:
			fmt.Fprintln(os.Stderr, "gotest: no shared PostgreSQL:", err)
		}
	}
	name, args := "go", buildArgs(user, p)
	if len(user) > 0 && user[0] == "--" && len(user) > 1 {
		// A wrapped runner (make test-go: factory/bin/split-go-test.py) takes the package parallelism from
		// LIGHT_REST_P; an explicit value in the caller's environment wins, like an explicit -p.
		name, args = user[1], user[2:]
		if os.Getenv("LIGHT_REST_P") == "" {
			env = append(env, "LIGHT_REST_P="+strconv.Itoa(p))
		}
	}
	fmt.Fprintf(os.Stderr, "gotest: %s %s\n", name, strings.Join(args, " "))
	cmd := exec.Command(name, args...)
	cmd.Env, cmd.Stdout, cmd.Stderr, cmd.Stdin = env, os.Stdout, os.Stderr, os.Stdin
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	if err := cmd.Start(); err != nil {
		fmt.Fprintln(os.Stderr, "gotest:", err)
		return 1
	}
	go func() {
		if s, ok := <-sig; ok {
			_ = cmd.Process.Signal(s)
		}
	}()
	if err := cmd.Wait(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			return ee.ExitCode()
		}
		fmt.Fprintln(os.Stderr, "gotest:", err)
		return 1
	}
	return 0
}

func hasSharedEnv(env []string) bool {
	for _, e := range env {
		if strings.HasPrefix(e, "ACTIVEDIQ_TEST_PG_SHARED_") {
			return true
		}
	}
	return false
}
