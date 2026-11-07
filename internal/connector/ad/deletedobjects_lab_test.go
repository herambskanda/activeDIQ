//go:build lab

package ad

import (
	"context"
	"testing"

	"github.com/skenzeriq/activediq/internal/directory/dn"
	"github.com/skenzeriq/activediq/internal/directory/sd"
	"github.com/skenzeriq/activediq/internal/platform/secret"
)

// TestLabReadDeletedObjectsDescriptor (T-1735) runs function (b2) against Samba as the domain
// Administrator: the container is resolved through the head's wellKnownObjects and its owner and DACL
// come back decoded by the typed primitive. A head without the Deleted Objects wellKnownObjects value
// is a protocol error. Samba proves the LDAP mechanics (control 417, SD_FLAGS 0x5, base scope); the
// non-administrator answer, the Read Control half and the ACE surviving an owner reset are Windows-only
// (T-1734, CC-WK-32 W in T-1736).
func TestLabReadDeletedObjectsDescriptor(t *testing.T) {
	_, cfg := labAdmin(t)
	env := labEnv(t)
	cfg.Credential = Credential{BindName: "Administrator@lab.activediq.test", Password: secret.FromBytes([]byte(env["LAB_ADMIN_PASSWORD"]))}
	s := labOpen(t, cfg)

	head, err := dn.Parse(labBase, dn.Strict)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := s.ReadDeletedObjectsDescriptor(context.Background(), dn.DNRef(head))
	if err != nil {
		t.Fatalf("b2 read: %v", err)
	}
	v, err := sd.Decode(raw)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !v.HasOwner || v.DACL.Kind != sd.List || len(v.DACL.ACEs) == 0 {
		t.Fatalf("owner %v, DACL kind %v with %d ACEs", v.HasOwner, v.DACL.Kind, len(v.DACL.ACEs))
	}
	if v.HasGroup || v.SACL.Kind != sd.Absent {
		t.Fatal("SD_FLAGS 0x5 must not return the group or the SACL")
	}

	users, err := dn.Parse("CN=Users,"+labBase, dn.Strict)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReadDeletedObjectsDescriptor(context.Background(), dn.DNRef(users)); CodeOf(err) != CodeProtocol {
		t.Fatalf("a head with no Deleted Objects value: %v", err)
	}
}
