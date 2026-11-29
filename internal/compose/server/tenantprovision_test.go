package server

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/compose/config"
	"github.com/skenzeriq/activediq/internal/platform/capability"
	"github.com/skenzeriq/activediq/internal/platform/tenant/provision"
)

func TestCapabilitiesFollowTheProfile(t *testing.T) {
	for name, want := range map[string]bool{"": false, "windows": false, "linux-oci": false, "saas": true} {
		caps, err := capabilities(config.Config{Profile: name})
		if err != nil || caps.Enabled(capability.TenantProvisioning) != want {
			t.Errorf("profile %q: tenant-provisioning = %v, %v; want %v", name, caps.Enabled(capability.TenantProvisioning), err, want)
		}
	}
	if _, err := capabilities(config.Config{Profile: "sass"}); err == nil {
		t.Error("an unknown profile must fail, not yield an empty set")
	}
}

// Acceptance 2: without the capability the command refuses before it reads a database or a key.
func TestTenantProvisionRefusesWithoutTheCapability(t *testing.T) {
	for _, prof := range []string{"", "linux-oci", "windows"} {
		env := map[string]string{config.EnvProfile: prof, config.EnvDatabaseDSN: "postgres://nowhere.invalid/x"}
		var out bytes.Buffer
		err := TenantProvision(context.Background(), []string{"--name", "Acme", "--key", "k"}, func(k string) string { return env[k] }, &out)
		if !errors.Is(err, provision.ErrCapabilityDisabled) || out.Len() != 0 {
			t.Errorf("profile %q: err = %v, output %q; want ErrCapabilityDisabled and no output", prof, err, out.String())
		}
	}
}

func TestTenantProvisionUsage(t *testing.T) {
	for _, args := range [][]string{nil, {"--name", "A"}, {"--key", "k"}, {"--name", "A", "--key", "k", "extra"}} {
		err := TenantProvision(context.Background(), args, func(string) string { return "" }, &bytes.Buffer{})
		if err == nil || !strings.HasPrefix(err.Error(), "usage:") {
			t.Errorf("args %v: err = %v; want usage", args, err)
		}
	}
}
