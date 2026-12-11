// The connections module's whole contact with the API: the generated client, typed (ADR-0004 rule 12).
import { ApiError, type createApiClient, unwrap } from "../../api/client";
import type { components } from "../../api/schema.gen";
import { t } from "./messages";

export type ApiClient = ReturnType<typeof createApiClient>;
type S = components["schemas"];

export type Connection = S["Connection"];
export type Health = S["ConnectionHealth"];

export const PERM_READ = "connections.read";
export const PERM_MANAGE = "connections.manage";
export const PERM_VERIFY = "connections.verify";
export const PERM_ENROL = "fleet.enrollment.issue";

/** One row per active or suspended connection the caller may read. The API lists no drafts. */
export async function listHealth(client: ApiClient, signal?: AbortSignal): Promise<Health[]> {
  const list = await unwrap(client.GET("/connections/health", { ...(signal ? { signal } : {}) }));
  return list.items;
}

/** How many connections the tenant has, drafts included. */
export async function countConnections(client: ApiClient, signal?: AbortSignal): Promise<number> {
  const s = await unwrap(client.GET("/connections/summary", { ...(signal ? { signal } : {}) }));
  return s.connectionCount;
}

export function getConnection(
  client: ApiClient,
  connectionId: string,
  signal?: AbortSignal,
): Promise<Connection> {
  return unwrap(
    client.GET("/connections/{connectionId}", {
      params: { path: { connectionId } },
      ...(signal ? { signal } : {}),
    }),
  );
}

export interface Failure {
  readonly status: number;
  /** The problem's own title; the server writes it for display and it carries no secret. */
  readonly title: string;
  readonly detail: string;
  readonly traceId?: string;
  readonly errors: readonly {
    readonly pointer?: string;
    readonly code: string;
    readonly detail: string;
  }[];
}

export function failureOf(error: unknown): Failure {
  if (!(error instanceof ApiError)) {
    return { status: 0, title: t("unreachableTitle"), detail: t("unreachableDetail"), errors: [] };
  }
  const p = error.problem;
  return {
    status: error.status,
    title: p.title,
    detail: p.detail ?? "",
    ...(typeof p.traceId === "string" ? { traceId: p.traceId } : {}),
    errors: (p.errors ?? []).map((e) => ({
      ...(e.pointer === undefined ? {} : { pointer: e.pointer }),
      code: e.code ?? "",
      detail: e.detail ?? "",
    })),
  };
}
