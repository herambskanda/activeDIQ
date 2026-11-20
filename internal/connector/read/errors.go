package read

import (
	"context"

	"google.golang.org/protobuf/proto"

	"github.com/skenzeriq/activediq/internal/connector/ad"
	"github.com/skenzeriq/activediq/internal/connector/write"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// Every error text is fixed: no GUID, DN, attribute value or connector message goes into it.

func refuse(code connectorv1.ErrorCode, retry connectorv1.RetryAdvice, msg string) error {
	return write.NewRefusal(code, retry, msg)
}

func invalid(field string) error {
	r := write.NewRefusal(connectorv1.ErrorCode_ERROR_CODE_INVALID_ARGUMENT, connectorv1.RetryAdvice_RETRY_ADVICE_NEVER, "invalid request")
	r.Err.Details = &connectorv1.ConnectorError_RejectedInput{RejectedInput: &connectorv1.RejectedInputDetails{RuleId: "InvalidReadRequest", Field: field}}
	return r
}

// pinRefusal: the DC that answered is not the DC the caller pinned (ADR-0005 rule 5, DM-15.I3).
// Never a silent switch. observed names the DC that answered; the DC did answer, so this is not
// UNREACHABLE_DC.
func pinRefusal(observed *connectorv1.DcIdentity) error {
	return withDC(refuse(connectorv1.ErrorCode_ERROR_CODE_DC_PIN_MISMATCH, connectorv1.RetryAdvice_RETRY_ADVICE_AFTER_REPLAN, "pinned domain controller is not the bound one"), observed)
}

// dcSwitchRefusal: the DC changed between the start and the end of one read.
func dcSwitchRefusal(observed *connectorv1.DcIdentity) error {
	return withDC(refuse(connectorv1.ErrorCode_ERROR_CODE_DC_PIN_MISMATCH, connectorv1.RetryAdvice_RETRY_ADVICE_AFTER_REPLAN, "domain controller changed during the read"), observed)
}

// identityRefusal: the bound DC's identity could not be established. A cancelled or timed-out call
// is CANCELLED, not an identity failure.
func identityRefusal(ctx context.Context, err error) error {
	if ctx.Err() != nil || ad.CodeOf(err) == ad.CodeCanceled {
		return cancelRefusal(nil)
	}
	return refuse(connectorv1.ErrorCode_ERROR_CODE_DC_IDENTITY_UNAVAILABLE, connectorv1.RetryAdvice_RETRY_ADVICE_SAME_DC_AFTER_BACKOFF, "domain controller identity unavailable")
}

func cancelRefusal(dc *connectorv1.DcIdentity) error {
	return withDC(refuse(connectorv1.ErrorCode_ERROR_CODE_CANCELLED, connectorv1.RetryAdvice_RETRY_ADVICE_NEVER, "call cancelled"), dc)
}

func withDC(err error, dc *connectorv1.DcIdentity) error {
	if r, ok := err.(*write.Refusal); ok && dc != nil {
		r.Err.Dc = proto.Clone(dc).(*connectorv1.DcIdentity)
	}
	return err
}

// mapAD maps a session error to the contract code; dc names the DC that produced it.
func mapAD(err error, dc *connectorv1.DcIdentity) error {
	code, retry, msg := classifyAD(err)
	r := write.NewRefusal(code, retry, msg)
	r.Err.Dc = proto.Clone(dc).(*connectorv1.DcIdentity)
	return r
}

// classifyAD is the code, retry advice and fixed text of a session error.
func classifyAD(err error) (connectorv1.ErrorCode, connectorv1.RetryAdvice, string) {
	code, retry, msg := connectorv1.ErrorCode_ERROR_CODE_PROVIDER_FAILURE, connectorv1.RetryAdvice_RETRY_ADVICE_NEVER, "directory read failed"
	switch ad.CodeOf(err) {
	case ad.CodeObjectNotFound:
		code, msg = connectorv1.ErrorCode_ERROR_CODE_OBJECT_NOT_FOUND, "object not found"
	case ad.CodeInsufficientRights:
		code, msg = connectorv1.ErrorCode_ERROR_CODE_INSUFFICIENT_RIGHTS, "insufficient rights"
	case ad.CodeUnreachable:
		code, retry, msg = connectorv1.ErrorCode_ERROR_CODE_UNREACHABLE_DC, connectorv1.RetryAdvice_RETRY_ADVICE_AFTER_REPLAN, "domain controller unreachable"
	case ad.CodeCanceled:
		code, msg = connectorv1.ErrorCode_ERROR_CODE_CANCELLED, "call cancelled"
	case ad.CodeBindFailed:
		code, msg = connectorv1.ErrorCode_ERROR_CODE_BIND_FAILED, "bind failed"
	case ad.CodeSecretAttribute:
		code, msg = connectorv1.ErrorCode_ERROR_CODE_SECRET_ATTRIBUTE, "attribute not readable"
	case ad.CodeAttributeNotAllowed:
		code, msg = connectorv1.ErrorCode_ERROR_CODE_ATTRIBUTE_NOT_ALLOWED, "attribute not allowed"
	case ad.CodeInvalidArgument, ad.CodeFilterRejected:
		code, msg = connectorv1.ErrorCode_ERROR_CODE_INVALID_ARGUMENT, "invalid request"
	case ad.CodeUnexpectedReferral:
		code, msg = connectorv1.ErrorCode_ERROR_CODE_UNEXPECTED_REFERRAL, "unexpected referral"
	}
	return code, retry, msg
}

// classNotAllowed: include_child_count on an object that is not an organizationalUnit or container.
func classNotAllowed() error {
	r := write.NewRefusal(connectorv1.ErrorCode_ERROR_CODE_INVALID_ARGUMENT, connectorv1.RetryAdvice_RETRY_ADVICE_NEVER, "invalid request")
	r.Err.Details = &connectorv1.ConnectorError_RejectedInput{RejectedInput: &connectorv1.RejectedInputDetails{RuleId: "ClassNotAllowed", Field: "include_child_count"}}
	return r
}
