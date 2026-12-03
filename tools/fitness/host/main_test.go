//go:build !windows

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// fakeDockerCLI records every call. The control probe cannot get out, and building the lab DC image never ends.
const fakeDockerCLI = `#!/bin/sh
echo "$*" >> "$FAKE_DOCKER_LOG"
case "$*" in
  "network inspect"*) echo "172.30.0.0/16 " ;;
  *"wget -q"*) exit 1 ;;
  "build "*) : > "$FAKE_DOCKER_LOG.building"; exec sleep 60 ;;
esac
`

// TestP6Process is `host p6` in a process of its own, for the test below.
func TestP6Process(t *testing.T) {
	if repo := os.Getenv("P6_PROCESS_REPO"); repo != "" {
		os.Exit(runP6([]string{"-repo", repo}))
	}
}

// A gate that stops `host p6` sends SIGTERM to its process group: the run still removes its network.
func TestTerminatedP6RemovesItsNetwork(t *testing.T) {
	if os.PathSeparator != '/' {
		t.Skip("needs a POSIX shell and signals")
	}
	dir := t.TempDir()
	log := filepath.Join(dir, "calls")
	if err := os.WriteFile(filepath.Join(dir, "docker"), []byte(fakeDockerCLI), 0o755); err != nil { //nolint:gosec // an executable test double
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestP6Process$")
	cmd.Env = append(os.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"), "FAKE_DOCKER_LOG="+log, "P6_PROCESS_REPO="+dir)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	ended := make(chan error, 1)
	go func() { ended <- cmd.Wait() }()
	group := -cmd.Process.Pid // the group this test just started
	defer func() { _ = syscall.Kill(group, syscall.SIGKILL) }()
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if _, err := os.Stat(log + ".building"); err == nil {
			break
		}
		if time.Now().After(deadline) {
			b, _ := os.ReadFile(log)
			t.Fatalf("the run never got to the lab image:\n%s", b)
		}
	}
	if err := syscall.Kill(group, syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ended:
	case <-time.After(15 * time.Second): // the gate's grace before SIGKILL
		t.Fatal("the run did not end within 15 s of SIGTERM")
	}
	b, _ := os.ReadFile(log)
	var network string
	for _, c := range strings.Split(string(b), "\n") {
		if f := strings.Fields(c); strings.HasPrefix(c, "network create ") {
			network = f[len(f)-1]
		}
	}
	if network == "" || !strings.Contains(string(b), "network rm "+network+"\n") {
		t.Fatalf("network %q was not removed:\n%s", network, b)
	}
}
