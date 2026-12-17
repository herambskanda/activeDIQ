// The workflow module's view of the API. Every shape that crosses the wire is derived from the
// generated contract (api/schema.gen.d.ts, from api/openapi/modules/workflow.yaml); nothing here
// is data and nothing is a guess about the server. Fixtures live in the tests.
import type { components } from "../../api/schema.gen";

type S = components["schemas"];

export type RequestSummary = S["RequestSummary"];
export type RequestDetail = S["RequestDetail"];
export type RequestPage = S["RequestPage"];
export type RequestCounts = S["RequestCounts"];
export type RequestItem = S["RequestItem"];
export type RequestItemPage = S["RequestItemPage"];
export type RequestDecision = S["RequestDecision"];
export type RequestAlert = S["RequestAlert"];
export type PlanCount = S["PlanCount"];
export type PersonRef = S["PersonRef"];
export type WorkflowSettings = S["WorkflowSettings"];
export type AlertSettings = S["WorkflowAlertSettings"];
export type AlertSettingsChange = S["SetWorkflowAlertSettingsRequest"];

export type Box = S["RequestBox"];
/** A state the server filters by, or the empty string for any. */
export type StateFilter = S["RequestStateQuery"] | "";
export type PriorityFilter = S["RequestPriorityQuery"] | "";
export type RequestKind = S["RequestKind"];
/** The orders the server offers (RequestSort); a leading minus is descending. */
export type SortKey = "number" | "kind" | "state" | "submitted";
export type Sort = SortKey | `-${SortKey}`;

export interface RequestListQuery {
  readonly box: Box;
  readonly state: StateFilter;
  readonly priority: PriorityFilter;
  /** The planned Action's id, or the empty string for any kind. */
  readonly kind: string;
  /** Text searched in the request number and the kind; empty for none. */
  readonly q: string;
  readonly sort: Sort;
  readonly limit: number;
  readonly cursor: string;
}

export type WorkflowErrorKind =
  | "unavailable"
  | "not_found"
  | "forbidden"
  | "step_up_required"
  | "plan_changed"
  | "conflict"
  | "not_approver"
  | "self_approval"
  | "assignee_changed"
  | "workflows_off"
  | "invalid_code"
  | "failed";

/** A call the server refused, mapped to the cases these screens show. */
export class WorkflowError extends Error {
  constructor(
    readonly kind: WorkflowErrorKind,
    /** Trace ID of the failed call, shown in the error panel. */
    readonly traceId?: string,
    /** The server's own sentence for the refusal, shown as it came. */
    readonly detail?: string,
  ) {
    super(kind);
  }
}

/** What the "Needs you" card shows: the server's count and the newest requests waiting for the viewer. */
export interface NeedsYou {
  readonly count: number;
  readonly items: readonly RequestSummary[];
}

/** The seam: everything the screens read or write. `api.ts` implements it over the generated client. */
export interface WorkflowApi {
  getSettings(signal?: AbortSignal): Promise<WorkflowSettings>;
  getAlertSettings(signal?: AbortSignal): Promise<AlertSettings>;
  /** Writes the three alert switches. Turning one off needs a fresh step-up (403 step_up_required). */
  setAlertSettings(settings: AlertSettingsChange): Promise<AlertSettings>;
  getCounts(signal?: AbortSignal): Promise<RequestCounts>;
  listRequests(query: RequestListQuery, signal?: AbortSignal): Promise<RequestPage>;
  getRequest(id: string, signal?: AbortSignal): Promise<RequestDetail>;
  listItems(id: string, cursor: string, signal?: AbortSignal): Promise<RequestItemPage>;
  /** Approve bound to the plan hash the viewer saw; the comment is optional. */
  approve(id: string, planHash: string, comment: string): Promise<RequestDetail>;
  /** Reject with a reason shown to the requester. */
  reject(id: string, planHash: string, reason: string): Promise<RequestDetail>;
  /** Re-verifies the second factor (TOTP) so the next decision passes. */
  confirmStepUp(code: string): Promise<void>;
  withdraw(id: string): Promise<RequestDetail>;
  /** Plans the failed items again; answers the new Request. */
  retryFailed(id: string): Promise<RequestDetail>;
  /** Plans a rejected, expired or withdrawn request again; answers the new Request. */
  resubmit(id: string): Promise<RequestDetail>;
  /** Marks the viewer's own failed-change alert of the request as seen. */
  acknowledgeAlert(id: string): Promise<RequestAlert>;
}
