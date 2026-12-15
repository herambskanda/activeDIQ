// The audit module's whole contact with the API: the generated client, typed (ADR-0004 rule 12).
import { ApiError, type createApiClient, unwrap } from "../../api/client";
import type { components } from "../../api/schema.gen";
import { t } from "./messages";

export type ApiClient = ReturnType<typeof createApiClient>;
export type AuditEvent = components["schemas"]["AuditEvent"];
export type AuditEventList = components["schemas"]["AuditEventList"];

export const PERM_READ = "audit.read";

/** The filters the API supports, as typed values. */
export interface Filters {
  readonly dc: string;
  readonly credentialId: string;
  readonly target: string;
  /** A UTC date, `YYYY-MM-DD`, or empty. */
  readonly from: string;
  readonly to: string;
}

export const NO_FILTERS: Filters = { dc: "", credentialId: "", target: "", from: "", to: "" };

const DAY_MS = 86_400_000;

/** `from` is the start of the day, `to` the start of the day after it (the API's `to` is exclusive). */
export function queryOf(f: Filters, cursor: string | null) {
  const query: {
    dc?: string;
    credentialId?: string;
    target?: string;
    from?: string;
    to?: string;
    cursor?: string;
  } = {};
  if (f.dc !== "") query.dc = f.dc;
  if (f.credentialId !== "") query.credentialId = f.credentialId;
  if (f.target !== "") query.target = f.target;
  if (f.from !== "") query.from = new Date(`${f.from}T00:00:00Z`).toISOString();
  if (f.to !== "") query.to = new Date(Date.parse(`${f.to}T00:00:00Z`) + DAY_MS).toISOString();
  if (cursor !== null) query.cursor = cursor;
  return query;
}

export const listEvents = (
  client: ApiClient,
  filters: Filters,
  cursor: string | null,
  signal?: AbortSignal,
): Promise<AuditEventList> =>
  unwrap(
    client.GET("/audit/events", {
      params: { query: queryOf(filters, cursor) },
      ...(signal ? { signal } : {}),
    }),
  );

export type FailureKind = "forbidden" | "bad-filter" | "error";
export interface Failure {
  readonly kind: FailureKind;
  readonly title: string;
  readonly detail: string;
  readonly traceId?: string;
}

export function failureOf(error: unknown): Failure {
  if (!(error instanceof ApiError)) {
    return { kind: "error", title: t("unreachableTitle"), detail: t("unreachableDetail") };
  }
  const { problem, status } = error;
  const trace = typeof problem.traceId === "string" ? { traceId: problem.traceId } : {};
  if (status === 403) {
    return { kind: "forbidden", title: t("noAccessTitle"), detail: t("noAccessDetail"), ...trace };
  }
  if (status === 400) {
    return {
      kind: "bad-filter",
      title: t("badFilterTitle"),
      detail: problem.detail ?? "",
      ...trace,
    };
  }
  return { kind: "error", title: problem.title, detail: problem.detail ?? "", ...trace };
}
