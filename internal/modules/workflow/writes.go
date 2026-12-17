package workflow

import (
	"context"

	"github.com/skenzeriq/activediq/internal/modules/workflow/api"
	"github.com/skenzeriq/activediq/internal/platform/apihost/apitypes"
)

var _ api.Handlers = (*Handlers)(nil)

// noEngine is the answer of every write that is not built. It reads and changes nothing.
func noEngine() error {
	return apitypes.NotImplemented("approval workflows cannot be changed by this version")
}

// Retry-failed-items is not built, and canRetryFailedItems stays false. It plans a new operation over the
// failed items of a closed Request alone, which needs the kernel's retry filter and a link to the source
// operation (see the M2d resubmit plan, step 3). Resubmit is in resubmit.go.

// RetryRequestFailedItems implements api.Handlers.
func (h *Handlers) RetryRequestFailedItems(context.Context, api.RetryRequestFailedItemsInput) (api.RetryRequestFailedItemsOutput, error) {
	return nil, noEngine()
}
