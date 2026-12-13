package config

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

// The fleet listener's settings (ADR-0008, T-0717).
const (
	// EnvFleetAddr is the bind address (host:port) of the fleet listener. Unset means no listener.
	EnvFleetAddr = "ACTIVEDIQ_FLEET_ADDR"
	// EnvFleetEndpoints is the comma-separated host:port list components dial. Required with EnvFleetAddr:
	// the server certificate is issued for exactly these names.
	EnvFleetEndpoints = "ACTIVEDIQ_FLEET_ENDPOINTS"
)

// maxFleetEndpoints is the most names one server certificate carries (ADR-0008 item 7).
const maxFleetEndpoints = 8

// FleetEndpoint is one address components dial.
type FleetEndpoint struct {
	Host string
	Port uint16
}

// loadFleet reads and validates the fleet settings. Whether each host is an acceptable certificate name
// (no wildcard, no loopback) is decided where the certificate is signed, which also fails startup.
func (c *Config) loadFleet(getenv func(string) string) error {
	addr, list := getenv(EnvFleetAddr), getenv(EnvFleetEndpoints)
	if addr == "" && list == "" {
		return nil
	}
	if addr == "" || list == "" {
		return fmt.Errorf("%s and %s must be set together", EnvFleetAddr, EnvFleetEndpoints)
	}
	if _, _, err := net.SplitHostPort(addr); err != nil {
		return fmt.Errorf("%s: must be host:port: %w", EnvFleetAddr, err)
	}
	if addr == c.APIAddr || addr == c.OpsAddr {
		return fmt.Errorf("%s must differ from %s and %s", EnvFleetAddr, EnvAPIAddr, EnvOpsAddr)
	}
	for part := range strings.SplitSeq(list, ",") {
		host, port, err := net.SplitHostPort(strings.TrimSpace(part))
		if err != nil || host == "" {
			return fmt.Errorf("%s: each entry must be host:port", EnvFleetEndpoints)
		}
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return fmt.Errorf("%s: port must be 1 to 65535", EnvFleetEndpoints)
		}
		c.FleetEndpoints = append(c.FleetEndpoints, FleetEndpoint{Host: host, Port: uint16(n)})
	}
	if len(c.FleetEndpoints) > maxFleetEndpoints {
		return fmt.Errorf("%s: at most %d entries", EnvFleetEndpoints, maxFleetEndpoints)
	}
	c.FleetAddr = addr
	return nil
}
