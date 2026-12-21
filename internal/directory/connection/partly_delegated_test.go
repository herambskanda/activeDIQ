package connection_test

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/skenzeriq/activediq/internal/directory/client"
	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// replay serves a recorded connector stream.
type replay struct {
	msgs []*connectorv1.VerifyConnectionResponse
}

func (r *replay) Recv() (*connectorv1.VerifyConnectionResponse, error) {
	if len(r.msgs) == 0 {
		return nil, io.EOF
	}
	m := r.msgs[0]
	r.msgs = r.msgs[1:]
	return m, nil
}

func (r *replay) VerifyConnection(context.Context, *connectorv1.VerifyConnectionRequest) (client.VerifyStream, error) {
	return r, nil
}

type noScope struct{}

func (noScope) VerifyScope(context.Context, connection.Connection) (client.VerifyScope, error) {
	return client.VerifyScope{}, nil
}

// A5c: the connector's stream for a partly delegated identity (kept current by
// connector/rights TestPartlyDelegatedStreamFixture) is no protocol error and is stored, every
// finding under its own fingerprint.
func TestVerifyRunWithPartlyDelegatedIdentity(t *testing.T) {
	raw, err := os.ReadFile("../../connector/rights/testdata/partly_delegated_stream.json")
	if err != nil {
		t.Fatal(err)
	}
	var lines []json.RawMessage
	if err := json.Unmarshal(raw, &lines); err != nil {
		t.Fatal(err)
	}
	src := &replay{}
	for _, l := range lines {
		m := &connectorv1.VerifyConnectionResponse{}
		if err := protojson.Unmarshal(l, m); err != nil {
			t.Fatal(err)
		}
		src.msgs = append(src.msgs, m)
	}
	h := hex.EncodeToString(src.msgs[0].GetHeader().GetVerificationId().GetValue())
	vid, err := connection.ParseVerificationID(h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:])
	if err != nil {
		t.Fatal(err)
	}
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := newSvc(t, s)
		ctx := context.Background()
		c := e.draft(t)
		cl := client.New(client.WithVerifyTransport(&replay{msgs: src.msgs}), client.WithVerifyScope(noScope{}))
		res, err := cl.VerifyConnection(ctx, connection.VerifyRequest{Connection: c, Kind: connection.KindManual, VerificationID: vid})
		if err != nil {
			t.Fatalf("protocol: %v", err)
		}
		e.cl.set(res, nil)
		out, err := e.svc.Activate(ctx, e.a, c.ID, human("alice"))
		if !errors.Is(err, connection.ErrActivationRefused) { // an unanswered root never activates
			t.Fatalf("activate: %v", err)
		}
		var v connection.Verification
		if err := e.db.WithTenant(ctx, e.a, func(ctx context.Context, tx store.Tx) (err error) {
			v, err = connection.Store{}.GetVerification(ctx, tx, c.ID, out.Verification.ID, true)
			return
		}); err != nil {
			t.Fatal(err)
		}
		missing, seen := 0, map[string]bool{}
		for _, f := range v.Findings {
			if seen[f.Fingerprint] {
				t.Fatalf("fingerprint stored twice: %s", f.Code)
			}
			seen[f.Fingerprint] = true
			if f.Code == "missing.family_right" {
				missing++
			}
		}
		if missing != 5 || len(v.Findings) != len(res.Findings) {
			t.Fatalf("stored %d findings, %d missing", len(v.Findings), missing)
		}
	})
}
