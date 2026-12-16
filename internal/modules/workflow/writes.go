package workflow

import (
	"context"

	"github.com/skenzeriq/activediq/internal/modules/workflow/api"
	"github.com/skenzeriq/activediq/internal/platform/apihost/apitypes"
)

var _ api.Handlers = (*Handlers)(nil)

// noEngine is the answer of every write until the approval engine exists. It reads and changes nothing.
func noEngine() error {
	return apitypes.NotImplemented("approval workflows cannot be changed by this version")
}

// SetWorkflowEnabled implements api.Handlers.
func (h *Handlers) SetWorkflowEnabled(context.Context, api.SetWorkflowEnabledInput) (api.SetWorkflowEnabledOutput, error) {
	return nil, noEngine()
}

// ApproveRequest implements api.Handlers.
func (h *Handlers) ApproveRequest(context.Context, api.ApproveRequestInput) (api.ApproveRequestOutput, error) {
	return nil, noEngine()
}

// RejectRequest implements api.Handlers.
func (h *Handlers) RejectRequest(context.Context, api.RejectRequestInput) (api.RejectRequestOutput, error) {
	return nil, noEngine()
}

// WithdrawRequest implements api.Handlers.
func (h *Handlers) WithdrawRequest(context.Context, api.WithdrawRequestInput) (api.WithdrawRequestOutput, error) {
	return nil, noEngine()
}

// ResubmitRequest implements api.Handlers.
func (h *Handlers) ResubmitRequest(context.Context, api.ResubmitRequestInput) (api.ResubmitRequestOutput, error) {
	return nil, noEngine()
}

// RetryRequestFailedItems implements api.Handlers.
func (h *Handlers) RetryRequestFailedItems(context.Context, api.RetryRequestFailedItemsInput) (api.RetryRequestFailedItemsOutput, error) {
	return nil, noEngine()
}
