package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// copyEdited copies the real proto tree to a temp dir and applies one textual edit to a file, so each
// RX5 fixture is the real contract with exactly one violation.
func copyEdited(t *testing.T, file string, edits ...string) string {
	t.Helper()
	dst := t.TempDir()
	src := "../../../proto"
	err := filepath.Walk(src, func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || !strings.HasSuffix(p, ".proto") {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if filepath.ToSlash(rel) == file {
			for i := 0; i+1 < len(edits); i += 2 {
				if !strings.Contains(string(b), edits[i]) {
					t.Fatalf("%s does not contain %q", file, edits[i])
				}
				b = []byte(strings.Replace(string(b), edits[i], edits[i+1], 1))
			}
		}
		out := filepath.Join(dst, rel)
		if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
			return err
		}
		return os.WriteFile(out, b, 0o600)
	})
	if err != nil {
		t.Fatal(err)
	}
	return dst
}

const (
	repl = "activediq/connector/v1/replication.proto"
	conn = "activediq/connector/v1/connector.proto"
	comm = "activediq/connector/v1/common.proto"
)

// TestRX5 is the failing fixture of every RX5 clause; the unedited tree is
// TestRepositoryContractPasses.
func TestRX5(t *testing.T) {
	req := "  uint32 max_concurrency = 5;\n"
	cases := []struct {
		name, file string
		edits      []string
	}{
		{"string field", repl, []string{req, req + "  string dc_name = 6;\n"}},
		{"bytes field", repl, []string{req, req + "  bytes blob = 6;\n"}},
		{"Dn field", repl, []string{"import \"activediq/connector/v1/read.proto\";\n", "import \"activediq/connector/v1/read.proto\";\nimport \"activediq/connector/v1/filter.proto\";\n", req, req + "  Dn base = 6;\n"}},
		{"Any field", repl, []string{"import \"activediq/connector/v1/read.proto\";\n", "import \"activediq/connector/v1/read.proto\";\nimport \"google/protobuf/any.proto\";\n", req, req + "  google.protobuf.Any extra = 6;\n"}},
		{"binary switch", repl, []string{req, req + "  bool binary = 6;\n"}},
		{"raw switch", repl, []string{req, req + "  bool raw_xml = 6;\n"}},
		{"attribute value lost", repl, []string{"  REPLICATION_ATTRIBUTE_LINK_FAILURES = 4;\n", ""}},
		{"attribute number reused", repl, []string{"REPLICATION_ATTRIBUTE_LINK_FAILURES = 4;", "REPLICATION_ATTRIBUTE_LINK_FAILURES = 3;\n  option allow_alias = true;"}},
		{"attribute added", repl, []string{"  REPLICATION_ATTRIBUTE_LINK_FAILURES = 4;\n", "  REPLICATION_ATTRIBUTE_LINK_FAILURES = 4;\n  REPLICATION_ATTRIBUTE_REPS_FROM = 5;\n"}},
		{"not server-streaming", conn, []string{"returns (stream ReadReplicationStatusResponse)", "returns (ReadReplicationStatusResponse)"}},
		{"client-streaming", conn, []string{"rpc ReadReplicationStatus(ReadReplicationStatusRequest)", "rpc ReadReplicationStatus(stream ReadReplicationStatusRequest)"}},
		{"operation number", comm, []string{"OPERATION_READ_REPLICATION_STATUS = 9;", "OPERATION_READ_REPLICATION_STATUS = 19;"}},
		{"eleventh RPC", conn, []string{"  rpc Plan(", "  rpc Extra(ReadReplicationStatusRequest) returns (stream ReadReplicationStatusResponse);\n  rpc Plan("}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			files, err := Compile(copyEdited(t, c.file, c.edits...))
			if err != nil {
				t.Fatalf("fixture does not compile: %v", err)
			}
			vs := Lint(files)
			found := false
			for _, v := range vs {
				if v.Rule == "RX5" && strings.Contains(v.String(), "[RX5]") {
					found = true
				}
			}
			if !found {
				t.Fatalf("want an RX5 violation, got %v", vs)
			}
		})
	}
}

func TestRX5RequiresThePackage(t *testing.T) {
	if got := rules(RequireReplication(mustCompile(t, base))); got != "RX5" {
		t.Fatalf("want RX5 for a tree without activediq.connector.v1, got %q", got)
	}
}
