import { Button, StatePanel } from "../../ds/components";
import type { Failure } from "./api";
import { t } from "./messages";

/** A failed read: the problem's title, and Retry unless asking again cannot change the answer. */
export function FailurePanel({
  failure,
  onRetry,
}: {
  readonly failure: Failure;
  readonly onRetry: () => void;
}) {
  const final = failure.status === 403 || failure.status === 404;
  return (
    <StatePanel
      tone="error"
      title={failure.title}
      actions={final ? undefined : <Button onClick={onRetry}>{t("retry")}</Button>}
    >
      {failure.detail !== "" && <p>{failure.detail}</p>}
      {failure.traceId !== undefined && (
        <p className="diq-mono">{t("traceId", { id: failure.traceId })}</p>
      )}
    </StatePanel>
  );
}
