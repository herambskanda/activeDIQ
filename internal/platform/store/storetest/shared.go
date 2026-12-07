package storetest

import (
	"context"
	"fmt"
	"os"
	"strings"
)

// The gate starts one PostgreSQL server per version for the whole run (tools/ci/gotest, T-1615) instead of
// one per test package, and tells every test binary where it is through ACTIVEDIQ_TEST_PG_SHARED_<version>:
// "host:port,adminpass,ownerpass,apppass". The credentials are generated for the run and live only in the
// environment of the gate's child processes. Each test still gets its own database (NewDatabase), so
// packages running in parallel share a server but never data. A package that changes cluster-wide state
// opts out with MainIsolated.

const sharedEnvPrefix = "ACTIVEDIQ_TEST_PG_SHARED_"

// SharedServers is a set of servers started for one gate run.
type SharedServers struct {
	servers []*Server
}

// StartShared starts one server for each of versions (shared tuning: more connections) and returns them.
// The caller exports Env() to the test processes and calls Stop when they are done.
func StartShared(versions []string) (*SharedServers, error) {
	if why := dockerUnavailable(); why != "" {
		return nil, fmt.Errorf("storetest: %s", why)
	}
	out := &SharedServers{}
	for _, v := range versions {
		s, err := launch(v, true)
		if err != nil {
			out.Stop()
			return nil, err
		}
		out.servers = append(out.servers, s)
	}
	return out, nil
}

// Env returns the environment entries that point test processes at the servers.
func (ss *SharedServers) Env() []string {
	var env []string
	for _, s := range ss.servers {
		env = append(env, sharedEnvPrefix+s.Version+"="+strings.Join([]string{s.addr, s.adminPass, s.ownerPass, s.appPass}, ","))
	}
	return env
}

// Stop removes every container.
func (ss *SharedServers) Stop() {
	for _, s := range ss.servers {
		s.stop()
	}
}

// attachShared returns the gate's shared server for version, or nil when the gate started none.
func attachShared(version string) (*Server, error) {
	v := os.Getenv(sharedEnvPrefix + version)
	if v == "" {
		return nil, nil
	}
	p := strings.Split(v, ",")
	if len(p) != 4 || p[0] == "" {
		return nil, fmt.Errorf("storetest: %s%s is malformed", sharedEnvPrefix, version)
	}
	s := &Server{Version: version, addr: p[0], adminPass: p[1], ownerPass: p[2], appPass: p[3], shared: true}
	if err := s.waitReady(context.Background()); err != nil {
		return nil, err
	}
	return s, nil
}
