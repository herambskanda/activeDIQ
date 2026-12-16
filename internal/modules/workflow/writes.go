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

// Resubmit and retry-failed-items are not built, and canResubmit and canRetryFailedItems stay false.
// Both plan a new operation, and neither can be done safely here: the kernel cannot force a hold, so a
// new plan no published definition matches would run with no approval; and no column records the
// Request it came from (previousRequestId). Retry also needs a plan over the failed items alone.

// ResubmitRequest implements api.Handlers.
func (h *Handlers) ResubmitRequest(context.Context, api.ResubmitRequestInput) (api.ResubmitRequestOutput, error) {
	return nil, noEngine()
}

// RetryRequestFailedItems implements api.Handlers.
func (h *Handlers) RetryRequestFailedItems(context.Context, api.RetryRequestFailedItemsInput) (api.RetryRequestFailedItemsOutput, error) {
	return nil, noEngine()
}
