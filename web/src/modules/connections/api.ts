// The connections module's whole contact with the API: the generated client, typed (ADR-0004 rule 12).
import { ApiError, type createApiClient, unwrap } from "../../api/client";
import type { components } from "../../api/schema.gen";
import { t } from "./messages";

export type ApiClient = ReturnType<typeof createApiClient>;
type S = components["schemas"];

export type Connection = S["Connection"];
export type Health = S["ConnectionHealth"];
export type Listed = S["ConnectionListItem"];
export type ConnectorToken = S["ConnectorToken"];
export type Verification = S["ConnectionVerification"];
export type Create = S["ConnectionCreate"];
export type Transport = S["ConnectionTransportInput"];

export const PERM_READ = "connections.read";
export const PERM_MANAGE = "connections.manage";
export const PERM_VERIFY = "connections.verify";
export const PERM_ENROL = "fleet.enrollment.issue";

/** One row per active or suspended connection the caller may read; a draft has no health. */
export async function listHealth(client: ApiClient, signal?: AbortSignal): Promise<Health[]> {
  const list = await unwrap(client.GET("/connections/health", { ...(signal ? { signal } : {}) }));
  return list.items;
}

/** Every connection the caller may read, drafts included: all pages of the cursor-paged list. */
export async function listConnections(client: ApiClient, signal?: AbortSignal): Promise<Listed[]> {
  const items: Listed[] = [];
  let cursor: string | null = null;
  do {
    const page: S["ConnectionList"] = await unwrap(
      client.GET("/connections", {
        params: { query: cursor === null ? {} : { cursor } },
        ...(signal ? { signal } : {}),
      }),
    );
    items.push(...page.items);
    cursor = page.page.nextCursor;
  } while (cursor !== null);
  return items;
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

/** The request ID every write of this module carries (it names the audit event and makes a retry safe). */
const requestId = (key: string) => ({ "Idempotency-Key": key });

export function createConnection(
  client: ApiClient,
  body: Create,
  key: string,
): Promise<Connection> {
  return unwrap(client.POST("/connections", { params: { header: requestId(key) }, body }));
}

export function verifyConnection(client: ApiClient, connectionId: string, key: string) {
  return unwrap(
    client.POST("/connections/{connectionId}/verify", {
      params: { path: { connectionId }, header: requestId(key) },
    }),
  );
}

export function activateConnection(client: ApiClient, connectionId: string, key: string) {
  return unwrap(
    client.POST("/connections/{connectionId}/activate", {
      params: { path: { connectionId }, header: requestId(key) },
    }),
  );
}

/** The response is the only place the token ever appears: nothing may cache it. */
export function issueConnectorToken(
  client: ApiClient,
  connectionId: string,
  key: string,
): Promise<ConnectorToken> {
  return unwrap(
    client.POST("/connections/{connectionId}/connector-token", {
      params: { path: { connectionId }, header: requestId(key) },
      cache: "no-store",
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
