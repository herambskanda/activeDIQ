package connectorv1

import (
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/runtime/protoimpl"
)

const redactedMaterial = "[REDACTED]"

// redactedString renders m as the generated String() would, with SecretValue.material replaced.
// It backs String() of the messages that can hold a secret (see tools/gen/proto, T-1645), so
// fmt %v / %+v / %s of an ApplyRequest never print the password. It works on a clone: the
// caller's secret bytes are left intact for the connector to use and zero.
func redactedString(m proto.Message) string {
	c := proto.Clone(m)
	switch v := c.(type) {
	case *SecretValue:
		if v.Material != nil {
			v.Material = []byte(redactedMaterial)
		}
	case *ApplyRequest:
		if v.SecretInput != nil && v.SecretInput.Material != nil {
			v.SecretInput.Material = []byte(redactedMaterial)
		}
	}
	return protoimpl.X.MessageStringOf(c)
}
