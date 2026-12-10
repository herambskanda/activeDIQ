package migration

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/skenzeriq/activediq/internal/modules/migration/parserhost"
	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
)

// The abort Action: it ends an active job, destroys its key in the same transaction, and audits why.
const (
	AbortJobActionID operation.ActionID = "migration.job.abort"
	AuditJobAborted  audit.Kind         = "migration.job.aborted"

	// AbortReasonTTL is a job left in an active state past its TTL; AbortReasonUser is an admin's abort.
	AbortReasonTTL  = "ttl"
	AbortReasonUser = "user"

	// destroyReasonJobEnd is what the key row records when the job ended for a parser reason.
	destroyReasonJobEnd = "job_end"
)

// A job its parser did not survive ends with the name of the limit or fault as its reason (the Limit of a
// *parserhost.Breach): never a value and never anything the file said.
var parserReasons = map[string]bool{
	parserhost.LimitWallTime: true, parserhost.LimitMemory: true, parserhost.LimitProcesses: true,
	parserhost.LimitOutputSize: true, parserhost.LimitOutputRecords: true, parserhost.OutputInvalid: true,
	parserhost.ParserDied: true, parserhost.ParserRejected: true,
}

// parserAbortKey marks the context of an abort that ParseJob itself runs, and carries what only that path
// may write into the audit event: the parser's refusal code and location (never a value of the file).
type parserAbortKey struct{}

type parserAbort struct{ reason, code, location string }

// abortReasonAllowed: user and ttl are what a caller may say. A parser reason is accepted only from the
// server's own parse path, so that no request can write "memory" into the audit of a job it ended itself.
func abortReasonAllowed(ctx context.Context, reason string) bool {
	if reason == AbortReasonTTL || reason == AbortReasonUser {
		return true
	}
	p, ok := ctx.Value(parserAbortKey{}).(parserAbort)
	return ok && parserReasons[reason] && p.reason == reason
}

// AbortJobInput names the job and why it ends. Reason ttl is refused unless the TTL sweep has already
// destroyed the job's key for that reason, so a caller cannot use it to end a live job early and call it
// an expiry.
type AbortJobInput struct {
	JobID  string `json:"jobId"`
	Reason string `json:"reason"`
}

type abortPayload struct {
	Tenant string `json:"tenant"`
	JobID  string `json:"jobId"`
	Reason string `json:"reason"`
}

// AbortOutcome is the state the job ended in.
type AbortOutcome struct {
	State string `json:"state"`
}

// applyAbort is named, not a literal in AbortJob, so the O3 guard can see that the write runs in a step.
func applyAbort(ctx context.Context, s step.Step, p operation.TypedStep[abortPayload]) (AbortOutcome, error) {
	if err := abortJob(ctx, s, p.Payload.JobID); err != nil {
		return AbortOutcome{}, err
	}
	// The key goes in the same transaction as the state (spec §6.4a.6): a job never ends with its
	// key alive, and an aborted job never has a key that was not destroyed.
	shredReason := p.Payload.Reason
	if parserReasons[shredReason] {
		shredReason = destroyReasonJobEnd
	}
	if err := shredJobKey(ctx, s.Tx(), p.Payload.Tenant, p.Payload.JobID, shredReason, time.Now()); err != nil {
		return AbortOutcome{}, err
	}
	return AbortOutcome{State: "cancelled"}, nil
}

// AbortJob builds the migration.job.abort Action.
func AbortJob() (operation.Action, error) {
	return operation.Define(operation.Typed[AbortJobInput, abortPayload, AbortOutcome]{
		Descriptor: operation.Descriptor{
			ID: AbortJobActionID, Version: 1, Permission: PermImport, ScopeClass: authz.ScopeTenant,
			Input:  "#/components/schemas/MigrationJobAbort",
			Target: operation.TargetStore, TargetClass: TargetClassJob,
			Reversibility: operation.Irreversible, AuditKind: AuditJobAborted,
		},
		Plan: func(ctx context.Context, pc operation.PlanContext, in AbortJobInput) ([]operation.TypedStep[abortPayload], error) {
			if !uuidRe.MatchString(in.JobID) || !abortReasonAllowed(ctx, in.Reason) {
				return nil, fmt.Errorf("%w: job id or abort reason malformed", operation.ErrInvalid)
			}
			tid, err := tenantOf(ctx, pc)
			if err != nil {
				return nil, err
			}
			target := authority.TargetRef{GUID: in.JobID, Class: TargetClassJob}
			j, found, err := getJob(ctx, pc.Tx, in.JobID)
			if err != nil {
				return nil, err
			}
			if !found {
				return nil, &operation.PlanRefusal{Code: "no_such_job", Target: target}
			}
			if j.State != "quarantined" && j.State != "running" {
				return nil, &operation.PlanRefusal{Code: "job_not_active", Target: target}
			}
			if in.Reason == AbortReasonTTL {
				if ok, err := keyDestroyedFor(ctx, pc.Tx, in.JobID, AbortReasonTTL); err != nil {
					return nil, err
				} else if !ok {
					return nil, &operation.PlanRefusal{Code: "ttl_not_expired", Target: target}
				}
			}
			diff := []operation.Change{
				{Attribute: "state", Before: []string{j.State}, After: []string{"cancelled"}},
				{Attribute: "reason", After: []string{in.Reason}},
			}
			if p, ok := ctx.Value(parserAbortKey{}).(parserAbort); ok && p.reason == in.Reason {
				if p.code != "" {
					diff = append(diff, operation.Change{Attribute: "code", After: []string{p.code}})
				}
				if p.location != "" {
					diff = append(diff, operation.Change{Attribute: "location", After: []string{p.location}})
				}
			}
			return []operation.TypedStep[abortPayload]{{
				Plan: operation.StepPlan{
					Target: target, Kind: string(AbortJobActionID),
					Diff:                diff,
					Reversibility:       operation.Irreversible,
					ReversibilityReason: "the upload and its key are destroyed; a job is not resumed",
				},
				Payload: abortPayload{Tenant: tid, JobID: in.JobID, Reason: in.Reason},
			}}, nil
		},
		Apply: applyAbort,
		Verify: func(ctx context.Context, s step.Step, p operation.TypedStep[abortPayload], o AbortOutcome) (operation.Verdict, error) {
			j, found, err := getJob(ctx, s.Tx(), p.Payload.JobID)
			if err != nil {
				return operation.Verdict{}, err
			}
			wrapped, _, _, keyFound, err := getJobKey(ctx, s.Tx(), p.Payload.JobID)
			if err != nil {
				return operation.Verdict{}, err
			}
			if !found || j.State != o.State || !keyFound || len(wrapped) != 0 {
				return operation.Verdict{Reason: "job_not_as_applied"}, nil
			}
			return operation.Verdict{OK: true}, nil
		},
		Inverse: func(operation.TypedStep[abortPayload], AbortOutcome) (AbortJobInput, error) {
			return AbortJobInput{}, operation.ErrIrreversible
		},
	})
}

// ErrJobNotActive is returned when a job to abort has already ended.
var ErrJobNotActive = errors.New("migration: the job is not active")

// ErrTTLNotExpired is returned when an expiry abort names a job whose key the sweep has not destroyed.
var ErrTTLNotExpired = errors.New("migration: the job has not passed its TTL")
