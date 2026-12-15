import { ApiError } from "../../api/client";
import type { ChipTone } from "../../ds/components";
import type { Counts } from "./api";
import { t } from "./messages";

export const CLASSES = ["exact", "changed", "manual", "not_supported"] as const;
export type FidelityClass = (typeof CLASSES)[number];

export const countOf = (counts: Counts, c: FidelityClass): number =>
  c === "not_supported" ? counts.notSupported : counts[c];

export function classLabel(c: string): string {
  if (c === "exact") return t("classExact");
  if (c === "changed") return t("classChanged");
  if (c === "manual") return t("classManual");
  if (c === "not_supported") return t("classNotSupported");
  return t("classOther");
}

export function classTone(c: string): ChipTone {
  if (c === "exact" || c === "changed") return "ok";
  return c === "manual" ? "warn" : "muted";
}

/** A reason code in plain words; an exact column has none, an unknown code gets the fallback. */
export function reasonText(code: string): string {
  switch (code) {
    case "":
      return "";
    case "set_at_create_only":
      return t("reasonSetAtCreate");
    case "separate_action":
      return t("reasonSeparateAction");
    case "chosen_by_id_not_by_name":
      return t("reasonByReference");
    case "naming_not_mapped":
      return t("reasonNaming");
    case "column_not_recognised":
      return t("reasonUnknownColumn");
    case "attribute_not_writable":
      return t("reasonNotWritable");
    default:
      return t("reasonFallback");
  }
}

export interface Failure {
  readonly title: string;
  readonly detail: string;
  readonly traceId?: string;
}

const failure = (title: string, detail: string, e: unknown): Failure => {
  const traceId = e instanceof ApiError ? e.problem.traceId : undefined;
  return { title, detail, ...(traceId ? { traceId } : {}) };
};

export function uploadFailure(e: unknown): Failure {
  if (e instanceof ApiError) {
    const codes = new Set((e.problem.errors ?? []).map((x) => x.code));
    if (codes.has("secret_column")) return failure(t("secretTitle"), t("secretDetail"), e);
    if (codes.has("unrecognised_header")) return failure(t("headerTitle"), t("headerDetail"), e);
    if (codes.has("unreadable_file"))
      return failure(t("unreadableTitle"), t("unreadableDetail"), e);
    if (e.status === 413 || codes.has("size_limit"))
      return failure(t("tooLargeTitle"), t("tooLargeDetail"), e);
    if (e.status === 409) return failure(t("conflictTitle"), t("conflictDetail"), e);
    if (e.status === 403) return failure(t("forbiddenTitle"), t("forbiddenDetail"), e);
  }
  return failure(t("uploadFailedTitle"), t("uploadFailedDetail"), e);
}

/** A failed report page. Retrying helps unless the job is gone or the role may not read it. */
export function loadFailure(e: unknown): Failure & { readonly retryable: boolean } {
  const status = e instanceof ApiError ? e.status : 0;
  if (status === 403)
    return { ...failure(t("forbiddenTitle"), t("forbiddenDetail"), e), retryable: false };
  if (status === 404)
    return { ...failure(t("notFoundTitle"), t("notFoundDetail"), e), retryable: false };
  return { ...failure(t("loadFailedTitle"), t("loadFailedDetail"), e), retryable: true };
}
