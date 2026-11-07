package scope

import "testing"

func TestDeletedObjectsDescriptorReadShape(t *testing.T) {
	op := DeletedObjectsDescriptorRead
	if got := op.Attributes(); len(got) != 1 || got[0] != "nTSecurityDescriptor" {
		t.Fatalf("attributes = %v", got)
	}
	cs := op.Controls()
	if len(cs) != 1 || cs[0].GetControlType() != "1.2.840.113556.1.4.417" {
		t.Fatalf("controls = %v", cs)
	}
	// Callers get copies: mutating them must not change the operation.
	op.Attributes()[0] = "*"
	op.Controls()[0] = nil
	if op.Attributes()[0] != "nTSecurityDescriptor" || op.Controls()[0] == nil {
		t.Fatal("operation was mutated through a returned slice")
	}
}

func TestShowDeletedIsCriticalWithoutValue(t *testing.T) {
	p := showDeleted{}.Encode()
	if len(p.Children) != 2 {
		t.Fatalf("children = %d, want OID and criticality only", len(p.Children))
	}
	if b, ok := p.Children[1].Value.(bool); !ok || !b {
		t.Fatalf("criticality = %v, want true", p.Children[1].Value)
	}
}
