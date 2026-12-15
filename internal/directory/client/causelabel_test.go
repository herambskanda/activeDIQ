package client

import (
	"errors"
	"fmt"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestCauseLabelNeverEchoesTheError(t *testing.T) {
	const secret = "CN=svc,DC=corp"
	cases := map[string]error{
		"no_tenant_in_context":  fmt.Errorf("%s: %w", secret, ErrReadTenant),
		"no_connector_endpoint": ErrNoEndpoint,
		"transport_Unavailable": fmt.Errorf("run: %w", sanitize(status.Error(codes.Unavailable, secret))),
		"other":                 errors.New(secret),
	}
	for want, err := range cases {
		if got := CauseLabel(err); got != want {
			t.Errorf("CauseLabel = %q, want %q", got, want)
		}
	}
}
