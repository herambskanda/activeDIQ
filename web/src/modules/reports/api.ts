// The reports module's whole contact with the API: the generated client, typed. Nothing else in the
// module calls it, and nothing here invents data (ADR-0004 rule 12).
import { ApiError, type createApiClient, type Problem, problemOf, unwrap } from "../../api/client";
import type { components } from "../../api/schema.gen";
import { t } from "./messages";

export type ApiClient = ReturnType<typeof createApiClient>;
type S = components["schemas"];

export type DefinitionSummary = S["ReportDefinitionSummary"];
export type Definition = S["ReportDefinition"];
export type Preset = S["ReportPreset"];
export type ColumnInfo = S["ReportColumnInfo"];
export type Run = S["ReportRun"];
export type RowPage = S["ReportRowPage"];
export type Row = S["ReportRow"];
export type Cell = S["ReportCell"];
export type Filter = S["ReportFilter"];
export type FilterView = S["ReportFilterView"];
export type Value = S["ReportValue"];
export type RunParameters = S["ReportRunParameters"];
export type ExportRecord = S["ReportExport"];
export type ExportFormat = S["ReportExportFormat"];
export type Schedule = S["ReportSchedule"];
export type ScheduleWrite = S["ReportScheduleWrite"];
export type Recipient = S["ReportRecipient"];
export type RecipientView = S["ReportRecipientView"];
export type Recurrence = S["ReportRecurrence"];
export type Preview = S["OperationPreview"];
export type RowDetail = S["ReportRowDetail"];
export type RowDetailMembership = S["ReportRowDetailMembership"];
export type DetailTime = S["ReportDetailTime"];
export type DetailText = S["ReportDetailText"];
export type DetailInteger = S["ReportDetailInteger"];

/** The library page size and the rows page size. The API caps both at 1000. */
export const DEFINITIONS_LIMIT = 50;
export const ROWS_LIMIT = 500;

/** The best matches the subject picker asks for; the server ranks them and says when there are more. */
export const SUBJECT_SEARCH_LIMIT = 10;

/** Searches the directory for the groups or users a report is about. The text travels in the body (ADR-0011 rule 15). */
export async function searchSubjects(
  client: ApiClient,
  kind: "group" | "user",
  q: string,
  signal: AbortSignal,
) {
  const result = await unwrap(
    client.POST("/directory/search", {
      body: { q, type: kind === "group" ? "groups" : "users", groupLimit: SUBJECT_SEARCH_LIMIT },
      signal,
    }),
  );
  const group = result.groups[0];
  return {
    refine: result.refine,
    more: group?.more === true,
    items: group?.items ?? [],
  };
}

export function listDefinitions(
  client: ApiClient,
  query: { q?: string; category?: string; cursor?: string; limit?: number },
  signal?: AbortSignal,
) {
  const params: { q?: string; category?: S["ReportCategory"]; cursor?: string; limit?: number } = {
    limit: query.limit ?? DEFINITIONS_LIMIT,
  };
  if (query.q) params.q = query.q;
  if (query.category) params.category = query.category as S["ReportCategory"];
  if (query.cursor) params.cursor = query.cursor;
  return unwrap(
    client.GET("/reports/definitions", {
      params: { query: params },
      ...(signal ? { signal } : {}),
    }),
  );
}

export function getDefinition(client: ApiClient, id: string, signal?: AbortSignal) {
  return unwrap(
    client.GET("/reports/definitions/{definitionId}", {
      params: { path: { definitionId: id } },
      ...(signal ? { signal } : {}),
    }),
  );
}

export function startRun(
  client: ApiClient,
  body: S["ReportRunCreate"],
  signal?: AbortSignal,
): Promise<Run> {
  return unwrap(client.POST("/reports/runs", { body, ...(signal ? { signal } : {}) }));
}

export function getRun(client: ApiClient, runId: string, signal?: AbortSignal): Promise<Run> {
  return unwrap(
    client.GET("/reports/runs/{runId}", {
      params: { path: { runId } },
      ...(signal ? { signal } : {}),
    }),
  );
}

export function cancelRun(client: ApiClient, runId: string): Promise<Run> {
  return unwrap(client.POST("/reports/runs/{runId}/cancel", { params: { path: { runId } } }));
}

export function retryRun(client: ApiClient, runId: string): Promise<Run> {
  return unwrap(client.POST("/reports/runs/{runId}/retry", { params: { path: { runId } } }));
}

export function listRows(
  client: ApiClient,
  runId: string,
  query: { cursor?: string; sortBy?: string; order?: "asc" | "desc" },
  signal?: AbortSignal,
): Promise<RowPage> {
  const params: {
    limit: number;
    cursor?: string;
    sortBy?: S["ReportColumnId"];
    order?: S["ReportSortOrder"];
  } = { limit: ROWS_LIMIT };
  if (query.cursor) params.cursor = query.cursor;
  if (query.sortBy) {
    params.sortBy = query.sortBy as S["ReportColumnId"];
    params.order = query.order ?? "asc";
  }
  return unwrap(
    client.GET("/reports/runs/{runId}/rows", {
      params: { path: { runId }, query: params },
      ...(signal ? { signal } : {}),
    }),
  );
}

/** The member names of a membership change come this many to a page ("Show 60 more"). */
export const MEMBER_PAGE = 60;

/**
 * The detail of one change-history row (USR-06 family). Names only; for a membership change `side`
 * picks which side's names are paged and `cursor` continues that side.
 */
export function getRowDetail(
  client: ApiClient,
  runId: string,
  rowKey: string,
  query: { side?: "added" | "removed"; cursor?: string },
  signal?: AbortSignal,
): Promise<RowDetail> {
  const params: { side?: "added" | "removed"; cursor?: string; limit: number } = {
    limit: MEMBER_PAGE,
  };
  if (query.side) params.side = query.side;
  if (query.cursor) params.cursor = query.cursor;
  return unwrap(
    client.GET("/reports/runs/{runId}/rows/{rowKey}/detail", {
      params: { path: { runId, rowKey }, query: params },
      ...(signal ? { signal } : {}),
    }),
  );
}

/** The mail relay as set, for the schedule sheet's note; throws when it cannot be read. */
export async function hasMailRelay(client: ApiClient, signal?: AbortSignal): Promise<boolean> {
  const settings = await unwrap(client.GET("/notify/settings", { ...(signal ? { signal } : {}) }));
  return settings.relay !== undefined;
}

/** What went wrong, in the kinds the screens show differently. */
export type FailureKind =
  | "forbidden" // no reports.run (or the scope is gone): the API answered 403
  | "unauthenticated"
  | "not-found"
  | "expired" // 410: the stored result is past its retention
  | "scope-changed" // 409 scope_changed_rerun: the role's scope changed since the run
  | "not-ready" // 409 run_not_ready / run_failed
  | "too-many-jobs" // 429 too_many_report_jobs
  | "row-cap" // 422: the result is over the format's row cap; nothing was created
  | "step-up" // 401 step-up-required: a fresh second-factor check is needed
  | "rate-limited"
  | "invalid"
  | "unreachable"
  | "error";

export interface Failure {
  readonly kind: FailureKind;
  readonly title: string;
  readonly detail: string;
  readonly traceId?: string;
}

/** The typed code of a problem: its own `code`, or the first error's. Clients branch on this, not on the status. */
export function problemCode(problem: Problem): string | undefined {
  return problem.code ?? problem.errors?.[0]?.code;
}

export function failureOf(error: unknown): Failure {
  if (!(error instanceof ApiError)) {
    return {
      kind: "unreachable",
      title: t("unreachableTitle"),
      detail: t("unreachableDetail"),
    };
  }
  const trace = error.problem.traceId;
  const withId = typeof trace === "string" ? { traceId: trace } : {};
  const code = problemCode(error.problem);
  switch (error.status) {
    case 401:
      if (error.problem.type.endsWith("/step-up-required")) {
        return {
          kind: "step-up",
          title: t("stepUpTitle"),
          detail: t("stepUpDetail"),
          ...withId,
        };
      }
      return {
        kind: "unauthenticated",
        title: t("unauthTitle"),
        detail: t("unauthDetail"),
        ...withId,
      };
    case 403:
      return {
        kind: "forbidden",
        title: t("forbiddenTitle"),
        detail: t("forbiddenDetail"),
        ...withId,
      };
    case 404:
      return {
        kind: "not-found",
        title: t("notFoundTitle"),
        detail: t("notFoundDetail"),
        ...withId,
      };
    case 410:
      return {
        kind: "expired",
        title: t("expiredTitle"),
        detail: t("expiredDetail"),
        ...withId,
      };
    case 409:
      if (code === "scope_changed_rerun") {
        return {
          kind: "scope-changed",
          title: t("scopeChangedTitle"),
          detail: t("scopeChangedDetail"),
          ...withId,
        };
      }
      return {
        kind: "not-ready",
        title: t("notReadyTitle"),
        detail: error.problem.detail ?? error.problem.title,
        ...withId,
      };
    case 429:
      if (code === "too_many_report_jobs") {
        return {
          kind: "too-many-jobs",
          title: t("tooManyJobsTitle"),
          detail: t("tooManyJobsDetail"),
          ...withId,
        };
      }
      return {
        kind: "rate-limited",
        title: t("rateTitle"),
        detail: t("rateDetail"),
        ...withId,
      };
    case 422:
      return {
        kind: "row-cap",
        title: t("rowCapTitle"),
        detail: error.problem.detail ?? error.problem.title,
        ...withId,
      };
    case 400:
      return {
        kind: "invalid",
        title: t("invalidTitle"),
        detail: error.problem.detail ?? error.problem.title,
        ...withId,
      };
    case 503:
      // The server's own sentence says what is missing (for an export: the file store setting).
      return {
        kind: "error",
        title: t("errorTitle"),
        detail: error.problem.detail ?? t("errorDetail"),
        ...withId,
      };
    default:
      return {
        kind: "error",
        title: t("errorTitle"),
        detail: t("errorDetail"),
        ...withId,
      };
  }
}

// ---- exports (spec 8.3) ------------------------------------------------------------------

/** Starts the export job of a run's stored result. 202: poll `getExport` until it ends. */
export function createExport(client: ApiClient, runId: string, format: ExportFormat) {
  return unwrap(
    client.POST("/reports/runs/{runId}/exports", {
      params: { path: { runId } },
      body: { format },
    }),
  );
}

export function getExport(client: ApiClient, exportId: string, signal?: AbortSignal) {
  return unwrap(
    client.GET("/reports/exports/{exportId}", {
      params: { path: { exportId } },
      ...(signal ? { signal } : {}),
    }),
  );
}

/** Deletes the stored file before it expires (FR-20). */
export async function deleteExport(client: ApiClient, exportId: string): Promise<void> {
  await unwrap(client.DELETE("/reports/exports/{exportId}", { params: { path: { exportId } } }));
}

// ---- schedules (spec 8.4) ------------------------------------------------------------------

export function listSchedules(
  client: ApiClient,
  query: { owner: "me" | "any"; cursor?: string },
  signal?: AbortSignal,
) {
  return unwrap(
    client.GET("/reports/schedules", {
      params: {
        query: {
          owner: query.owner,
          limit: 100,
          ...(query.cursor ? { cursor: query.cursor } : {}),
        },
      },
      ...(signal ? { signal } : {}),
    }),
  );
}

export function getSchedule(client: ApiClient, scheduleId: string, signal?: AbortSignal) {
  return unwrap(
    client.GET("/reports/schedules/{scheduleId}", {
      params: { path: { scheduleId } },
      ...(signal ? { signal } : {}),
    }),
  );
}

/** What saving would do: the diff and the confirmations it needs. Nothing is written. */
export function previewCreateSchedule(
  client: ApiClient,
  body: ScheduleWrite,
  signal?: AbortSignal,
): Promise<Preview> {
  return unwrap(
    client.POST("/reports/schedules/previews/create", {
      body,
      ...(signal ? { signal } : {}),
    }),
  );
}

/** Creates the schedule (the Action reports.schedule.create). `operationId` is the undo handle. */
export async function createSchedule(
  client: ApiClient,
  body: ScheduleWrite,
): Promise<{ schedule: Schedule | null; held: boolean; operationId: string | null }> {
  const { data, error, response } = await client.POST("/reports/schedules", { body });
  if (!response.ok || data === undefined) {
    throw new ApiError(problemOf(error, response), response.status);
  }
  const operationId = response.headers.get("ActiveDIQ-Operation-Id");
  // 202: the write waits for an approval; there is no schedule yet.
  if (response.status === 202) return { schedule: null, held: true, operationId };
  return { schedule: data as Schedule, held: false, operationId };
}

/** Undoes a schedule Action by its operation id. */
export async function undoScheduleOperation(client: ApiClient, operationId: string) {
  await unwrap(
    client.POST("/reports/schedules/operations/{operationId}/undo", {
      params: { path: { operationId } },
      body: { confirmations: [] },
    }),
  );
}

/** Pauses a schedule. 202 means the write is held for an approval; 200 is done. */
export async function pauseSchedule(
  client: ApiClient,
  scheduleId: string,
): Promise<"done" | "held"> {
  const { error, response } = await client.POST("/reports/schedules/{scheduleId}/pause", {
    params: { path: { scheduleId } },
  });
  if (!response.ok) throw new ApiError(problemOf(error, response), response.status);
  return response.status === 202 ? "held" : "done";
}

/** Resumes a schedule, confirming every external recipient as classified now (R5). */
export async function resumeSchedule(
  client: ApiClient,
  scheduleId: string,
  confirmedExternal: string[],
): Promise<"done" | "held"> {
  const { error, response } = await client.POST("/reports/schedules/{scheduleId}/resume", {
    params: { path: { scheduleId } },
    body: { confirmedExternal },
  });
  if (!response.ok) throw new ApiError(problemOf(error, response), response.status);
  return response.status === 202 ? "held" : "done";
}
