package config

import "testing"

func TestFleetSettings(t *testing.T) {
	load := func(env map[string]string) (Config, error) {
		return Load(func(k string) string { return env[k] })
	}
	if c, err := load(nil); err != nil || c.FleetAddr != "" || c.FleetEndpoints != nil {
		t.Fatalf("off by default: %v %q", err, c.FleetAddr)
	}
	c, err := load(map[string]string{EnvFleetAddr: "0.0.0.0:8443", EnvFleetEndpoints: "fleet.example.test:8443, 192.0.2.10:9443"})
	if err != nil || len(c.FleetEndpoints) != 2 || c.FleetEndpoints[1] != (FleetEndpoint{Host: "192.0.2.10", Port: 9443}) {
		t.Fatalf("valid: %v %+v", err, c.FleetEndpoints)
	}
	for name, env := range map[string]map[string]string{
		"address without endpoints": {EnvFleetAddr: ":8443"},
		"endpoints without address": {EnvFleetEndpoints: "fleet.example.test:8443"},
		"bad address":               {EnvFleetAddr: "8443", EnvFleetEndpoints: "fleet.example.test:8443"},
		"same as api":               {EnvFleetAddr: DefaultAPIAddr, EnvFleetEndpoints: "fleet.example.test:8443"},
		"endpoint without port":     {EnvFleetAddr: ":8443", EnvFleetEndpoints: "fleet.example.test"},
		"port zero":                 {EnvFleetAddr: ":8443", EnvFleetEndpoints: "fleet.example.test:0"},
		"empty host":                {EnvFleetAddr: ":8443", EnvFleetEndpoints: ":8443"},
		"nine endpoints":            {EnvFleetAddr: ":8443", EnvFleetEndpoints: "a.test:1,b.test:1,c.test:1,d.test:1,e.test:1,f.test:1,g.test:1,h.test:1,i.test:1"},
	} {
		if _, err := load(env); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
