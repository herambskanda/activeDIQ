import { useCallback } from "react";

import "./workflow.css";
import { formatDateTime } from "../../app/i18n";
import { navigate, useLocation } from "../../app/location";
import { Button, Link, Skeleton, StatePanel } from "../../ds/components";
import { useWorkflowApi } from "./api-context";
import { ti } from "./inbox-messages";
import { INBOX_PATH, requestPath, REQUESTS_PATH } from "./paths";
import { requestNumber } from "./status";
import type { RequestPage, RequestSummary } from "./types";
import { type Loaded, useAsync } from "./use-async";

/** Rows per page; the server pages by cursor and caps a page at 50. */
export const INBOX_PAGE_SIZE = 25;

const MINUTE_MS = 60_000;
const HOUR_MS = 60 * MINUTE_MS;
const DAY_MS = 24 * HOUR_MS;

/** "4 min ago" style age of a submission, from the server's timestamp. */
export function ageOf(iso: string, now: number): string {
  const ms = Math.max(0, now - Date.parse(iso));
  const rtf = new Intl.RelativeTimeFormat(undefined, { numeric: "auto" });
  if (ms >= DAY_MS) return rtf.format(-Math.floor(ms / DAY_MS), "day");
  if (ms >= HOUR_MS) return rtf.format(-Math.floor(ms / HOUR_MS), "hour");
  return rtf.format(-Math.floor(ms / MINUTE_MS), "minute");
}

/** The inbox's data: the requests assigned to the viewer, one server page at a time. */
export function useInbox(cursor: string) {
  const api = useWorkflowApi();
  return useAsync(
    useCallback(
      (s: AbortSignal): Promise<RequestPage> =>
        api.listRequests(
          {
            box: "to-approve",
            state: "",
            priority: "",
            kind: "",
            q: "",
            sort: "-submitted",
            limit: INBOX_PAGE_SIZE,
            cursor,
          },
          s,
        ),
      [api, cursor],
    ),
  );
}

function Row({ r, now }: { readonly r: RequestSummary; readonly now: number }) {
  return (
    <li>
      <span>
        <strong>{r.actionName}</strong>{" "}
        <span className="diq-mono wf-sub-line">{requestNumber(r.number)}</span>
        <span className="wf-sub-line">
          {ti("requestedBy", { name: r.requester.displayName })} - {ti("items", { n: r.itemCount })}
        </span>
        <span className="wf-sub-line" title={formatDateTime(r.submittedAt)}>
          {ti("age", { age: ageOf(r.submittedAt, now) })}
        </span>
      </span>
      {/* Approving needs the plan's rows shown, so both verdicts are taken on the Request page. */}
      <Link to={requestPath(r.requestId)}>
        <span aria-label={ti("decideLabel", { title: r.actionName })}>{ti("decide")}</span>
      </Link>
    </li>
  );
}

/** Props-driven body, so every state is testable. */
export function InboxBody({
  state,
  onRetry,
  onNext,
  now,
}: {
  readonly state: Loaded<RequestPage>;
  readonly onRetry: () => void;
  readonly onNext: (cursor: string) => void;
  readonly now: number;
}) {
  if (state.status === "loading") return <Skeleton rows={5} label={ti("loading")} />;
  if (state.status === "failed") {
    const { kind, traceId } = state.error;
    if (kind === "workflows_off") {
      return (
        <StatePanel title={ti("offTitle")}>
          <p>{ti("offBody")}</p>
        </StatePanel>
      );
    }
    if (kind === "forbidden") {
      return (
        <StatePanel title={ti("forbiddenTitle")}>
          <p>{ti("forbiddenBody")}</p>
        </StatePanel>
      );
    }
    return (
      <StatePanel
        tone="error"
        title={ti("errorTitle")}
        actions={<Button onClick={onRetry}>{ti("retry")}</Button>}
      >
        {traceId !== undefined && <p className="diq-mono">{ti("traceId", { id: traceId })}</p>}
      </StatePanel>
    );
  }
  const { items, nextCursor, total } = state.value;
  if (items.length === 0) {
    return (
      <StatePanel
        title={ti("emptyTitle")}
        actions={
          <Link to={REQUESTS_PATH}>{ti("emptyAction")}</Link>
        }
      >
        <p>{ti("emptyBody")}</p>
      </StatePanel>
    );
  }
  return (
    <section className="wf-card" aria-label={ti("listLabel")}>
      <ul className="wf-needs-list">
        {items.map((r) => (
          <Row key={r.requestId} r={r} now={now} />
        ))}
      </ul>
      <p className="wf-sub">{ti("pageInfo", { n: items.length, total })}</p>
      {nextCursor !== null && nextCursor !== undefined && (
        <div className="wf-actions">
          <Button onClick={() => onNext(nextCursor)}>{ti("nextPage")}</Button>
        </div>
      )}
    </section>
  );
}

/** The Approvals inbox: Requests assigned to the viewer. The page cursor is in the address. */
export function InboxPage() {
  const { search } = useLocation();
  const cursor = search.get("cursor") ?? "";
  const { state, reload } = useInbox(cursor);
  const total = state.status === "ready" ? state.value.total : 0;
  return (
    <div className="diq-page">
      <header className="wf-head">
        <div>
          <h1 className="diq-page__title">{ti("title")}</h1>
          <p className="wf-sub">{total > 0 ? ti("sub", { total }) : ti("subEmpty")}</p>
        </div>
      </header>
      <div className="wf-gap">
        <InboxBody
          state={state}
          onRetry={reload}
          onNext={(c) => navigate(`${INBOX_PATH}?cursor=${encodeURIComponent(c)}`)}
          now={Date.now()}
        />
      </div>
    </div>
  );
}
