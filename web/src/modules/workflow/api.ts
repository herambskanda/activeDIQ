// The workflow module's whole contact with the API: the generated client, typed. Nothing else in the
// module calls it, and nothing here invents data (ADR-0004 rule 12).
import { ApiError, type createApiClient, unwrap } from "../../api/client";
import {
  type RequestListQuery,
  WorkflowError,
  type WorkflowApi,
  type WorkflowErrorKind,
} from "./types";

export type ApiClient = ReturnType<typeof createApiClient>;

/** The codes a refused decision carries in errors[].code (spec FR-25 and the kernel's approver rules). */
const DECISION_CODES: Readonly<Record<string, WorkflowErrorKind>> = {
  step_up_required: "step_up_required",
  plan_changed: "plan_changed",
  not_approver: "not_approver",
  self_approval: "self_approval",
  assignee_changed: "assignee_changed",
  feature_disabled: "workflows_off",
};

const codesOf = (e: ApiError): readonly string[] => [
  ...(e.problem.code === undefined ? [] : [e.problem.code]),
  ...(e.problem.errors ?? []).map((x) => x.code),
];

/** Maps a failed call to the case a screen shows; anything unknown is a plain failure with its trace. */
export function toWorkflowError(e: unknown): WorkflowError {
  if (!(e instanceof ApiError)) return new WorkflowError("unavailable");
  const traceId = e.problem.traceId;
  const words = e.problem.detail ?? e.problem.title;
  const refusal = (kind: WorkflowErrorKind) => new WorkflowError(kind, traceId, words);
  for (const code of codesOf(e)) {
    const kind = DECISION_CODES[code];
    if (kind !== undefined) return refusal(kind);
  }
  if (e.status === 404) return refusal("not_found");
  if (e.status === 403) return refusal("forbidden");
  // A 409 with no more specific code: the request no longer awaits this caller's decision.
  if (e.status === 409) return refusal("conflict");
  return refusal("failed");
}

async function call<T>(p: Promise<{ data?: T; error?: unknown; response: Response }>): Promise<T> {
  try {
    return await unwrap(p);
  } catch (e) {
    throw toWorkflowError(e);
  }
}

/** `signal` only when there is one (exactOptionalPropertyTypes). */
const withSignal = (signal: AbortSignal | undefined): { signal?: AbortSignal } =>
  signal === undefined ? {} : { signal };

const key = (): { "Idempotency-Key": string } => ({ "Idempotency-Key": crypto.randomUUID() });

/** The real `WorkflowApi`, over the generated client. */
export function createWorkflowApi(client: ApiClient): WorkflowApi {
  return {
    getSettings: (signal) => call(client.GET("/workflow/settings", { ...withSignal(signal) })),
    getAlertSettings: (signal) =>
      call(client.GET("/workflow/alert-settings", { ...withSignal(signal) })),
    setAlertSettings: (settings) =>
      call(client.PUT("/workflow/alert-settings", { body: settings })),
    getCounts: (signal) => call(client.GET("/requests/counts", { ...withSignal(signal) })),
    listRequests: (q: RequestListQuery, signal) =>
      call(
        client.GET("/requests", {
          params: {
            query: {
              box: q.box,
              limit: q.limit,
              sort: q.sort,
              ...(q.kind === "" ? {} : { kind: q.kind }),
              ...(q.q === "" ? {} : { q: q.q }),
              ...(q.state === "" ? {} : { state: q.state }),
              ...(q.priority === "" ? {} : { priority: q.priority }),
              ...(q.cursor === "" ? {} : { cursor: q.cursor }),
            },
          },
          ...withSignal(signal),
        }),
      ),
    getRequest: (id, signal) =>
      call(
        client.GET("/requests/{requestId}", {
          params: { path: { requestId: id } },
          ...withSignal(signal),
        }),
      ),
    listItems: (id, cursor, signal) =>
      call(
        client.GET("/requests/{requestId}/items", {
          params: { path: { requestId: id }, query: cursor === "" ? {} : { cursor } },
          ...withSignal(signal),
        }),
      ),
    approve: (id, planHash, comment) =>
      call(
        client.POST("/requests/{requestId}/approve", {
          params: { path: { requestId: id }, header: key() },
          body: { planHash, ...(comment === "" ? {} : { comment }) },
        }),
      ),
    reject: (id, planHash, reason) =>
      call(
        client.POST("/requests/{requestId}/reject", {
          params: { path: { requestId: id }, header: key() },
          body: { planHash, reason },
        }),
      ),
    async confirmStepUp(code) {
      const { response } = await client.POST("/auth/step-up", { body: { code } });
      if (response.status === 204) return;
      // Every refusal of the re-verify route has one shape: a wrong, replayed or paused code.
      throw new WorkflowError(response.status === 403 ? "invalid_code" : "failed");
    },
    withdraw: (id) =>
      call(
        client.POST("/requests/{requestId}/withdraw", {
          params: { path: { requestId: id }, header: key() },
        }),
      ),
    retryFailed: (id) =>
      call(
        client.POST("/requests/{requestId}/retry-failed-items", {
          params: { path: { requestId: id }, header: key() },
        }),
      ),
    resubmit: (id) =>
      call(
        client.POST("/requests/{requestId}/resubmit", {
          params: { path: { requestId: id }, header: key() },
        }),
      ),
    acknowledgeAlert: (id) =>
      call(
        client.POST("/requests/{requestId}/alert/acknowledge", {
          params: { path: { requestId: id }, header: key() },
        }),
      ),
  };
}
