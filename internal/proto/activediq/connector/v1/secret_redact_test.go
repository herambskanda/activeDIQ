package connectorv1_test

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
	"google.golang.org/protobuf/types/descriptorpb"
)

const secretMarker = "Tr0ub4dor&3-marker"

func applyWithSecret() *connectorv1.ApplyRequest {
	return &connectorv1.ApplyRequest{
		SecretInput: &connectorv1.SecretValue{Material: []byte(secretMarker)},
	}
}

// T-1645 AC1: no String()/fmt rendering of an ApplyRequest carries the secret bytes.
func TestSecretValueMaterialRedacted(t *testing.T) {
	req := applyWithSecret()
	for name, out := range map[string]string{
		"%v":                 fmt.Sprintf("%v", req),
		"%+v":                fmt.Sprintf("%+v", req),
		"String()":           req.String(),
		"SecretValue String": req.GetSecretInput().String(),
	} {
		if strings.Contains(out, secretMarker) {
			t.Errorf("%s leaks the secret: %q", name, out)
		}
	}
	if !strings.Contains(req.String(), "secret_input") {
		t.Error("redaction must keep the field presence visible")
	}
}

// AC2: the field option is on the descriptor.
func TestSecretValueMaterialDebugRedactOption(t *testing.T) {
	fd := (&connectorv1.SecretValue{}).ProtoReflect().Descriptor().Fields().ByName("material")
	opts, ok := fd.Options().(*descriptorpb.FieldOptions)
	if !ok || !opts.GetDebugRedact() {
		t.Fatal("SecretValue.material must carry debug_redact = true")
	}
}

// protobuf-go ignores debug_redact in prototext and protojson, so a direct Format/Marshal of an
// ApplyRequest leaks the secret. Accepted residual (T-1645): prove no production path does it.
// prototext is banned outright in non-test code (nothing uses it); protojson is banned in any
// file that mentions the write messages.
func TestNoProtojsonOnWriteMessages(t *testing.T) {
	root := filepath.Join("..", "..", "..", "..", "..")
	for _, dir := range []string{"internal", "cmd"} {
		_ = filepath.WalkDir(filepath.Join(root, dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") ||
				strings.HasSuffix(p, ".pb.go") {
				return nil
			}
			b, _ := os.ReadFile(p)
			s := string(b)
			if strings.Contains(s, "encoding/prototext") {
				t.Errorf("%s imports prototext, which does not honour debug_redact and would leak SecretValue", p)
			}
			if strings.Contains(s, "encoding/protojson") &&
				(strings.Contains(s, "ApplyRequest") || strings.Contains(s, "SecretValue")) {
				t.Errorf("%s renders write messages with protojson, which does not honour debug_redact", p)
			}
			return nil
		})
	}
}

// The caller's secret must survive String() (the connector still needs it to encode and zero).
func TestRedactionDoesNotMutateRequest(t *testing.T) {
	req := applyWithSecret()
	_ = req.String()
	if string(req.GetSecretInput().GetMaterial()) != secretMarker {
		t.Fatal("String() altered the secret bytes")
	}
}
