import { Button, Link, StatePanel } from "../../ds/components";
import { t } from "./messages";
import { REQUESTS_PATH } from "./paths";
import type { WorkflowError } from "./types";

/** A failed read: what happened in words, the trace, and Retry unless asking again cannot change it. */
export function FailurePanel({
  error,
  title,
  onRetry,
}: {
  readonly error: WorkflowError;
  readonly title: string;
  readonly onRetry: () => void;
}) {
  switch (error.kind) {
    case "not_found":
      return (
        <StatePanel title={t("notFoundTitle")} actions={undefined}>
          <p>{t("notFoundBody")}</p>
          <Link to={REQUESTS_PATH}>{t("back")}</Link>
        </StatePanel>
      );
    case "forbidden":
      return (
        <StatePanel tone="error" title={t("forbiddenTitle")}>
          <p>{t("forbiddenBody")}</p>
          <Link to={REQUESTS_PATH}>{t("back")}</Link>
        </StatePanel>
      );
    case "workflows_off":
      return (
        <StatePanel title={t("offTitle")}>
          <p>{t("offBody")}</p>
          <Link to={REQUESTS_PATH}>{t("back")}</Link>
        </StatePanel>
      );
    default:
      return (
        <StatePanel
          tone="error"
          title={title}
          actions={<Button onClick={onRetry}>{t("retry")}</Button>}
        >
          <p>{error.kind === "unavailable" ? t("unavailableBody") : t("errorBody")}</p>
          {error.traceId !== undefined && (
            <p className="diq-mono">{t("traceId", { id: error.traceId })}</p>
          )}
        </StatePanel>
      );
  }
}
