package ad

import "testing"

func TestBitLockerKeyID(t *testing.T) {
	for cn, want := range map[string]string{
		"2024-03-04T10:11:12-08:00{A1B2C3D4-0000-1111-2222-333344445555}": "a1b2c3d4",
		"2024-03-04T10:11:12+05:30{a1b2c3d4-0000-1111-2222-333344445555}": "a1b2c3d4",
		"{00000000-0000-0000-0000-000000000000}":                          "00000000",
	} {
		if got, ok := BitLockerKeyID(cn); !ok || got != want {
			t.Errorf("%q: got %q %v want %q", cn, got, ok, want)
		}
	}
	for _, cn := range []string{"", "Priya", "{A1B2C3D4}", "x{A1B2C3D4-0000-1111-2222-333344445555}y", "{G1B2C3D4-0000-1111-2222-333344445555}", "123456789012345678901234567890123456789012345678"} {
		if got, ok := BitLockerKeyID(cn); ok {
			t.Errorf("%q must not parse, got %q", cn, got)
		}
	}
}
