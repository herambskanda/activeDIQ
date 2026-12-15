// The account module's whole contact with the API: the generated client, typed (ADR-0004 rule 12).
import { ApiError, type createApiClient, unwrap } from "../../api/client";
import type { components } from "../../api/schema.gen";
import { t } from "./messages";

export type ApiClient = ReturnType<typeof createApiClient>;
export type AccountProfile = components["schemas"]["AccountProfile"];

export const getProfile = (client: ApiClient, signal?: AbortSignal): Promise<AccountProfile> =>
  unwrap(client.GET("/account/profile", { ...(signal ? { signal } : {}) }));

export interface Failure {
  readonly title: string;
  readonly detail: string;
  readonly retryable: boolean;
  readonly traceId?: string;
}

export function failureOf(error: unknown): Failure {
  if (!(error instanceof ApiError)) {
    return { title: t("unreachableTitle"), detail: t("unreachableDetail"), retryable: true };
  }
  const { problem, status } = error;
  const trace = typeof problem.traceId === "string" ? { traceId: problem.traceId } : {};
  if (status === 401) {
    return { title: t("unauthTitle"), detail: t("unauthDetail"), retryable: false, ...trace };
  }
  if (status === 501) {
    return {
      title: t("unavailableTitle"),
      detail: t("unavailableDetail"),
      retryable: false,
      ...trace,
    };
  }
  return { title: problem.title, detail: problem.detail ?? "", retryable: true, ...trace };
}
