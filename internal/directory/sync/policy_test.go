package sync

import (
	"testing"
	"time"

	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

func i64(n int64) *connectorv1.AttributeValue {
	return &connectorv1.AttributeValue{Value: &connectorv1.AttributeValue_Int64Value{Int64Value: n}}
}

func attr(name string, v *connectorv1.AttributeValue) *connectorv1.Attribute {
	return &connectorv1.Attribute{Name: name, Values: []*connectorv1.AttributeValue{v}, Complete: true}
}

func TestDomainPolicyOf(t *testing.T) {
	const min30 = 30 * 60 * 10_000_000
	en := &connectorv1.DirectoryEntry{Attributes: []*connectorv1.Attribute{
		attr("lockoutDuration", i64(-min30)),
		attr("maxPwdAge", i64(-9223372036854775808)),
		attr("msDS-LogonTimeSyncInterval", &connectorv1.AttributeValue{Value: &connectorv1.AttributeValue_Int32Value{Int32Value: 14}}),
		attr("msDS-Behavior-Version", &connectorv1.AttributeValue{Value: &connectorv1.AttributeValue_Int32Value{Int32Value: 7}}),
	}}
	p := domainPolicyOf(en)
	if p.FunctionalLevel == nil || *p.FunctionalLevel != 7 {
		t.Fatalf("functional level: %v", p.FunctionalLevel)
	}
	if p.LockoutDuration == nil || p.LockoutDuration.Ticks != min30 {
		t.Fatalf("lockout duration: %+v", p.LockoutDuration)
	}
	if p.MaxPwdAge == nil || !p.MaxPwdAge.Forever {
		t.Fatalf("max pwd age: %+v", p.MaxPwdAge)
	}
	if p.LogonSyncIntervalDays == nil || *p.LogonSyncIntervalDays != 14 {
		t.Fatalf("logon sync: %v", p.LogonSyncIntervalDays)
	}
	// Absent, wrong type and codec-refused values are "not read", never a guess.
	bad := domainPolicyOf(&connectorv1.DirectoryEntry{Attributes: []*connectorv1.Attribute{
		attr("lockoutDuration", i64(5)),
		attr("maxPwdAge", &connectorv1.AttributeValue{Value: &connectorv1.AttributeValue_Text{Text: "x"}}),
	}})
	if bad.LockoutDuration != nil || bad.MaxPwdAge != nil || bad.LogonSyncIntervalDays != nil {
		t.Fatalf("expected nothing read: %+v", bad)
	}
}

func TestPSOReadAt(t *testing.T) {
	at := time.Unix(100, 0)
	if !psoReadAt(true, 0, at).Equal(at) {
		t.Fatal("visible empty container proves no PSO")
	}
	if !psoReadAt(false, 0, at).IsZero() {
		t.Fatal("unreadable container proves nothing")
	}
	if !psoReadAt(true, 2, at).IsZero() {
		t.Fatal("PSOs without applies edges are not a complete set")
	}
}

func TestPSOKindOf(t *testing.T) {
	cls := func(c string) *connectorv1.DirectoryEntry {
		return &connectorv1.DirectoryEntry{Attributes: []*connectorv1.Attribute{{Name: "objectClass",
			Values: []*connectorv1.AttributeValue{{Value: &connectorv1.AttributeValue_Text{Text: "top"}}, {Value: &connectorv1.AttributeValue_Text{Text: c}}}}}}
	}
	if psoKindOf(cls("msDS-PasswordSettings")) != psoEntry || psoKindOf(cls("msDS-PasswordSettingsContainer")) != psoContainerEntry || psoKindOf(cls("user")) != notPSO {
		t.Fatal("classification")
	}
}
