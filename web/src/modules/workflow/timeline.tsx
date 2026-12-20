import { formatDateTime } from "../../app/i18n";
import { Link } from "../../ds/components";
import { t } from "./messages";
import { requestPath } from "./paths";
import { isOpen, stateText } from "./status";
import type { RequestDecision, RequestDetail } from "./types";

export type TimelineEvent =
  | { readonly kind: "submitted"; readonly at: string; readonly by: string }
  | { readonly kind: "decision"; readonly at: string; readonly decision: RequestDecision }
  | { readonly kind: "follows"; readonly requestId: string }
  | { readonly kind: "finished"; readonly state: string };

/**
 * What the Request page reports, in order. Only what the contract carries: the submission and each
 * decision have a time; a link to the earlier Request and the closing state do not, so they show
 * without one (the server sends no time for a hold, a retry, a resubmission or the finish).
 */
export function timelineEvents(d: RequestDetail): readonly TimelineEvent[] {
  const r = d.request;
  const decisions = [...d.decisions].sort((a, b) => a.decidedAt.localeCompare(b.decidedAt));
  return [
    ...(d.previousRequestId === null
      ? []
      : [{ kind: "follows", requestId: d.previousRequestId } as const]),
    { kind: "submitted", at: r.submittedAt, by: r.requester.displayName },
    ...decisions.map((x) => ({ kind: "decision", at: x.decidedAt, decision: x }) as const),
    ...(isOpen(r.state)
      ? []
      : [{ kind: "finished", state: stateText(r.state, d.outcome) } as const]),
  ];
}

function decisionTitle(e: RequestDecision): string {
  const by = e.decider.displayName;
  return e.decision === "approve"
    ? t("timelineApproved", { by })
    : e.decision === "reject"
      ? t("timelineRejected", { by })
      : e.decision === "pass"
        ? t("timelinePassed", { by })
        : by;
}

const Time = ({ at }: { readonly at: string }) => (
  <time className="diq-mono wf-sub-line" dateTime={at}>
    {formatDateTime(at)}
  </time>
);

export function RequestTimeline({ detail }: { readonly detail: RequestDetail }) {
  const events = timelineEvents(detail);
  return (
    <section className="wf-card" aria-labelledby="wf-timeline-title">
      <h2 id="wf-timeline-title">{t("timelineTitle")}</h2>
      <ol className="wf-timeline">
        {events.map((e, i) => {
          switch (e.kind) {
            case "follows":
              return (
                <li key={`f-${i}`}>
                  <strong>{t("timelineFollows")}</strong>
                  <Link to={requestPath(e.requestId)}>{t("timelineFollowsLink")}</Link>
                </li>
              );
            case "submitted":
              return (
                <li key={`s-${i}`}>
                  <strong>{t("timelineSubmitted", { by: e.by })}</strong>
                  <Time at={e.at} />
                </li>
              );
            case "decision":
              return (
                <li key={`d-${i}`}>
                  <strong>{decisionTitle(e.decision)}</strong>
                  <Time at={e.at} />
                  {e.decision.comment !== null && <span>{e.decision.comment}</span>}
                </li>
              );
            case "finished":
              return (
                <li key={`x-${i}`}>
                  <strong>{t("timelineFinished", { state: e.state })}</strong>
                </li>
              );
          }
        })}
      </ol>
    </section>
  );
}
