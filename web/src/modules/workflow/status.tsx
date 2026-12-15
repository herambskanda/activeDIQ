import { Chip, type ChipTone } from "../../ds/components";
import { t } from "./messages";
import type { RequestState } from "./types";

const TONES: Record<RequestState, ChipTone> = {
  waiting: "warn",
  running: "muted",
  completed: "ok",
  rejected: "crit",
  partly_failed: "warn",
  expired: "warn",
  withdrawn: "muted",
  closed: "muted",
};

export function stateText(s: RequestState): string {
  switch (s) {
    case "waiting":
      return t("stateWaiting");
    case "running":
      return t("stateRunning");
    case "completed":
      return t("stateCompleted");
    case "rejected":
      return t("stateRejected");
    case "partly_failed":
      return t("statePartlyFailed");
    case "expired":
      return t("stateExpired");
    case "withdrawn":
      return t("stateWithdrawn");
    case "closed":
      return t("stateClosed");
  }
}

/** The state always shows as words; the tone only adds colour and a glyph. */
export function StateChip({ state }: { readonly state: RequestState }) {
  return <Chip tone={TONES[state]}>{stateText(state)}</Chip>;
}
