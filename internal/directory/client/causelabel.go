package client

import (
	"context"
	"errors"

	"google.golang.org/grpc/status"
)

// causeLabels are the failures of a connector call that have a name of their own.
var causeLabels = []struct {
	err   error
	label string
}{
	{ErrReadTenant, "no_tenant_in_context"},
	{ErrNoEndpoint, "no_connector_endpoint"},
	{ErrReadConnection, "connection_not_routable"},
	{ErrStreamProtocol, "stream_protocol"},
	{ErrVerifyInput, "verify_input"},
	{ErrIdentityMissing, "identity_missing"},
	{ErrIdentityMismatch, "identity_mismatch"},
	{context.DeadlineExceeded, "deadline"},
	{context.Canceled, "cancelled"},
}

// CauseLabel names the class of err for a log line. Every label is fixed text or the name of a
// protocol enum value: nothing from the error's own text, which can hold a host or a DN, is returned.
func CauseLabel(err error) string {
	for _, c := range causeLabels {
		if errors.Is(err, c.err) {
			return c.label
		}
	}
	var re *RemoteError
	if errors.As(err, &re) {
		return "connector_" + re.Err.GetCode().String()
	}
	if st, ok := status.FromError(err); ok && err != nil {
		return "transport_" + st.Code().String()
	}
	return "other"
}
