import { Chip, type ChipTone } from "../../ds/components";
import { t } from "./messages";
import type { RequestDetail, RequestItem, RequestSummary } from "./types";

/** The request number as people read and search it: R-0112. */
export const requestNumber = (n: number): string => `R-${String(n).padStart(4, "0")}`;

type State = RequestSummary["state"];
type Outcome = RequestDetail["outcome"];

/** States where the request still waits for a decision. */
export const isOpen = (s: State): boolean =>
  s === "submitted" || s === "in_review" || s === "in_approval";

/** States where an approved request is being applied; the page re-reads itself. */
export const isRunning = (s: State): boolean =>
  s === "approved" || s === "awaiting_run" || s === "executing";

/** The chip's words. A closed request says how it ended when the page knows (the list does not). */
export function stateText(s: State | "running", outcome?: Outcome): string {
  switch (s) {
    case "submitted":
      return t("stateSubmitted");
    case "in_review":
      return t("stateInReview");
    case "in_approval":
      return t("stateWaiting");
    case "running": // the list filter's one value for the three states below
    case "approved":
    case "awaiting_run":
    case "executing":
      return t("stateRunning");
    case "closed":
      return outcome === "completed"
        ? t("stateCompleted")
        : outcome === "partial"
          ? t("statePartlyFailed")
          : outcome === "failed"
            ? t("stateFailed")
            : t("stateClosed");
    case "rejected":
      return t("stateRejected");
    case "cancelled":
      return t("stateCancelled");
    case "expired":
      return t("stateExpired");
    case "withdrawn":
      return t("stateWithdrawn");
    default:
      // An open enum: a value this client does not know shows as it came.
      return s;
  }
}

function toneOf(s: State, outcome?: Outcome): ChipTone {
  if (isOpen(s)) return "warn";
  if (isRunning(s)) return "muted";
  if (s === "closed") {
    return outcome === "completed"
      ? "ok"
      : outcome === "partial"
        ? "warn"
        : outcome === "failed"
          ? "crit"
          : "muted";
  }
  if (s === "rejected") return "crit";
  if (s === "expired") return "warn";
  return "muted";
}

/** The state always shows as words; the tone only adds colour and a glyph. */
export function StateChip({
  state,
  outcome,
}: {
  readonly state: State;
  readonly outcome?: Outcome;
}) {
  return <Chip tone={toneOf(state, outcome)}>{stateText(state, outcome)}</Chip>;
}

/** What a plan row or plan count does, in words. An open enum: an unknown effect shows as it came. */
export function effectText(e: RequestItem["effect"]): string {
  switch (e) {
    case "create":
      return t("effectCreate");
    case "modify":
      return t("effectModify");
    case "delete":
      return t("effectDelete");
    case "move":
      return t("effectMove");
    case "enable":
      return t("effectEnable");
    case "disable":
      return t("effectDisable");
    case "reset":
      return t("effectReset");
    case "noop":
      return t("effectNoop");
    default:
      return e;
  }
}
