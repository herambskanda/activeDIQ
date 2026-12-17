// The settings module's whole contact with the API: the generated client, typed (ADR-0004 rule 12).
import { ApiError, type createApiClient, unwrap } from "../../api/client";
import type { components } from "../../api/schema.gen";
import { t } from "./messages";

export type ApiClient = ReturnType<typeof createApiClient>;
type S = components["schemas"];

export type MailSettings = S["NotifySettings"];
export type MailSettingsUpdate = S["NotifySettingsUpdate"];
export type RelaySecurity = S["NotifyRelaySecurity"];

export const getMailSettings = (client: ApiClient, signal?: AbortSignal): Promise<MailSettings> =>
  unwrap(client.GET("/notify/settings", { ...(signal ? { signal } : {}) }));

/** Replaces the whole state (step-up). */
export const putMailSettings = (client: ApiClient, body: MailSettingsUpdate) =>
  unwrap(client.PUT("/notify/settings", { body }));

/** Sets the relay login (step-up). The password is write-only: no read ever returns it. */
export const putRelayLogin = (client: ApiClient, username: string, password: string) =>
  unwrap(client.PUT("/notify/settings/credentials", { body: { username, password } }));

export type SiemDestination = S["SiemDestination"];

export const listSiemDestinations = (
  client: ApiClient,
  signal?: AbortSignal,
): Promise<S["SiemDestinationList"]> =>
  unwrap(client.GET("/notify/siem-destinations", { ...(signal ? { signal } : {}) }));

export const getSiemDestination = (
  client: ApiClient,
  id: string,
  signal?: AbortSignal,
): Promise<SiemDestination> =>
  unwrap(
    client.GET("/notify/siem-destinations/{destinationId}", {
      params: { path: { destinationId: id } },
      ...(signal ? { signal } : {}),
    }),
  );

export type FailureKind = "forbidden" | "step-up" | "conflict" | "not-found" | "error";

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
  if (status === 401 && problem.type.endsWith("/step-up-required")) {
    return { kind: "step-up", title: t("stepUpTitle"), detail: t("stepUpDetail"), ...trace };
  }
  if (status === 403) {
    return { kind: "forbidden", title: t("noAccessTitle"), detail: t("noAccessDetail"), ...trace };
  }
  if (status === 404) {
    return {
      kind: "not-found",
      title: t("siemNotFoundTitle"),
      detail: t("siemNotFoundDetail"),
      ...trace,
    };
  }
  if (status === 409) {
    return { kind: "conflict", title: t("conflictTitle"), detail: t("conflictDetail"), ...trace };
  }
  return { kind: "error", title: problem.title, detail: problem.detail ?? "", ...trace };
}
