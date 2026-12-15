import { useCallback } from "react";

import "./workflow.css";
import { formatDateTime } from "../../app/i18n";
import { Button, Link, Skeleton, StatePanel } from "../../ds/components";
import { useWorkflowApi } from "./api-context";
import { t } from "./messages";
import { requestPath, REQUESTS_PATH } from "./paths";
import type { NeedsYou as NeedsYouData } from "./types";
import { type Loaded, useAsync } from "./use-async";

/**
 * The "Needs you" card, props-driven: the count and up to five requests with a link each. Zero
 * shows nothing at all (no card, no empty message).
 */
export function NeedsYouCard({
  state,
  onRetry,
}: {
  readonly state: Loaded<NeedsYouData>;
  readonly onRetry: () => void;
}) {
  if (state.status === "loading") return <Skeleton rows={3} label={t("needsLoading")} />;
  if (state.status === "failed") {
    return (
      <StatePanel
        tone="error"
        title={t("needsErrorTitle")}
        actions={<Button onClick={onRetry}>{t("retry")}</Button>}
      >
        {state.error.traceId !== undefined && (
          <p className="diq-mono">{t("traceId", { id: state.error.traceId })}</p>
        )}
      </StatePanel>
    );
  }
  const { count, items } = state.value;
  if (count === 0) return null;
  return (
    <section className="wf-card" aria-labelledby="wf-needs-h">
      <h2 id="wf-needs-h">{t("needsTitle")}</h2>
      <p>{t("needsSub", { n: count })}</p>
      <ul className="wf-needs-list">
        {items.slice(0, 5).map((r) => (
          <li key={r.id}>
            <span>
              <strong>{r.title}</strong>
              <span className="wf-sub-line">
                {r.kind} - {r.requestedBy} - {formatDateTime(r.raisedAt)}
              </span>
            </span>
            <Link to={requestPath(r.id)}>
              <span aria-label={t("needsReviewLabel", { number: r.number, title: r.title })}>
                {t("needsReview")}
              </span>
            </Link>
          </li>
        ))}
      </ul>
      <p className="wf-sub">
        {count > Math.min(items.length, 5) ? (
          <>
            {t("needsShowing", { shown: Math.min(items.length, 5), n: count })}{" "}
            <Link to={REQUESTS_PATH}>{t("needsOpenAll", { n: count })}</Link>
          </>
        ) : (
          <Link to={REQUESTS_PATH}>{t("needsOpenOne")}</Link>
        )}
      </p>
    </section>
  );
}

/** The data hook behind the card and the nav badge: the server's count and first five. */
export function useNeedsYou() {
  const api = useWorkflowApi();
  return useAsync(useCallback((s: AbortSignal) => api.getNeedsYou(s), [api]));
}

/** The card wired to the API, for the Home page to mount. */
export function NeedsYou() {
  const { state, reload } = useNeedsYou();
  return <NeedsYouCard state={state} onRetry={reload} />;
}

/** The nav badge count: 0 while loading, failed or when nothing waits (the shell shows none then). */
export function useNeedsYouCount(): number {
  const { state } = useNeedsYou();
  return state.status === "ready" ? state.value.count : 0;
}
