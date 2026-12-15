// The workflow module's view of the planned API (api/openapi/modules/workflow.yaml, being written in
// parallel). These are local mirrors, not generated types: when the contract lands, `WorkflowApi`
// is implemented over the generated client and the shapes below are replaced by its schemas. Nothing
// here is data; fixtures live in the tests.

export type RequestState =
  | "waiting"
  | "running"
  | "completed"
  | "rejected"
  | "partly_failed"
  | "expired"
  | "withdrawn"
  | "closed";

export type Box = "approve" | "mine" | "all";
export type SortKey = "number" | "title" | "state" | "requestedBy" | "raisedAt";

export interface RequestSummary {
  readonly id: string;
  /** The human number, for example "R-0112". */
  readonly number: string;
  readonly title: string;
  readonly kind: string;
  readonly state: RequestState;
  readonly requestedBy: string;
  /** ISO 8601. */
  readonly raisedAt: string;
}

export interface RequestListQuery {
  readonly box: Box;
  readonly q: string;
  readonly state: string;
  readonly kind: string;
  readonly requestedBy: string;
  readonly sort: SortKey;
  readonly order: "asc" | "desc";
  readonly limit: number;
  readonly cursor: string;
}

export interface RequestList {
  readonly items: readonly RequestSummary[];
  /** Matching rows in this box under these filters. */
  readonly total: number;
  readonly nextCursor: string | null;
  /** Distinct values present in the box, to fill the filters. */
  readonly facets: {
    readonly states: readonly RequestState[];
    readonly kinds: readonly string[];
    readonly requesters: readonly string[];
  };
  /** Box sizes. `all` is absent unless the viewer holds workflow.admin. */
  readonly counts: { readonly approve: number; readonly mine: number; readonly all?: number };
}

export interface WorkflowSettings {
  readonly enabled: boolean;
  /** Present for 14 days after a switch, to viewers allowed to see it. */
  readonly change?: {
    readonly enabled: boolean;
    readonly by: string;
    readonly at: string;
    readonly closedRequests: number;
  };
}

export type EffectTone = "normal" | "warn";
export interface PlanEffect {
  /** Short label: "Creates", "Groups", "Blocked", "Unchanged", "Irreversible". */
  readonly label: string;
  readonly summary: string;
  readonly count: number;
  readonly tone: EffectTone;
}

export type ItemEffectTone = "ok" | "muted" | "warn" | "crit";
export interface RequestItem {
  readonly id: string;
  readonly name: string;
  readonly identifier: string;
  readonly upn: string;
  readonly container: string;
  readonly effect: { readonly label: string; readonly tone: ItemEffectTone };
}

export interface ItemPage {
  readonly items: readonly RequestItem[];
  readonly total: number;
  readonly nextCursor: string | null;
}

export interface TimelineEntry {
  readonly id: string;
  readonly title: string;
  readonly at: string;
  readonly text?: string;
}

export interface RequestDetail {
  readonly id: string;
  readonly number: string;
  readonly title: string;
  readonly kind: string;
  readonly state: RequestState;
  readonly requestedBy: string;
  readonly raisedAt: string;
  readonly objectCount: number;
  readonly objectNoun: string;
  /** Opaque version of the plan; sent back with a decision so a changed plan is refused. */
  readonly planVersion: string;
  readonly planValidUntil?: string;
  readonly effects: readonly PlanEffect[];
  readonly approvers: string;
  /** Why this viewer can or cannot decide, in the server's words. */
  readonly whyYou: string;
  /** What the viewer may do now. The server decides; the client only shows. */
  readonly viewer: {
    readonly canDecide: boolean;
    readonly canWithdraw: boolean;
    readonly canRetry: boolean;
    /** Count of objects an approval would act on (for the button label). */
    readonly approveCount: number;
    readonly retryCount: number;
  };
  /** Result line of a finished request (counts and, for a failure, the cause). */
  readonly outcome?: {
    readonly tone: "ok" | "warn" | "crit" | "info";
    readonly title: string;
    readonly text: string;
  };
  readonly timeline: readonly TimelineEntry[];
  readonly operationId?: string;
}

export type DecisionInput = {
  readonly decision: "approve" | "reject";
  readonly reason: string;
  readonly planVersion: string;
};

export type WorkflowErrorKind =
  | "unavailable"
  | "not_found"
  | "forbidden"
  | "step_up_required"
  | "plan_changed"
  | "decided_elsewhere"
  | "not_approver"
  | "workflows_off"
  | "invalid_code"
  | "failed";

/** A write or read the server refused, mapped to the cases this screen shows. */
export class WorkflowError extends Error {
  constructor(
    readonly kind: WorkflowErrorKind,
    /** Trace ID of the failed call, shown in the error panel. */
    readonly traceId?: string,
    /** Who decided first, for `decided_elsewhere`; the changed text for `plan_changed`. */
    readonly detail?: string,
  ) {
    super(kind);
  }
}

export interface NeedsYou {
  readonly count: number;
  /** At most five, newest first. */
  readonly items: readonly RequestSummary[];
}

/** The seam: everything the screens read or write. The real implementation wraps the generated client. */
export interface WorkflowApi {
  getSettings(signal?: AbortSignal): Promise<WorkflowSettings>;
  listRequests(query: RequestListQuery, signal?: AbortSignal): Promise<RequestList>;
  getRequest(id: string, signal?: AbortSignal): Promise<RequestDetail>;
  listItems(id: string, cursor: string, signal?: AbortSignal): Promise<ItemPage>;
  decide(id: string, input: DecisionInput): Promise<void>;
  /** Re-verifies the second factor (TOTP) so the next write passes. */
  confirmStepUp(code: string): Promise<void>;
  withdraw(id: string): Promise<void>;
  retryFailed(id: string): Promise<void>;
  getNeedsYou(signal?: AbortSignal): Promise<NeedsYou>;
}
