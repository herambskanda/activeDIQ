import { Fragment, useCallback, useEffect, useRef, useState } from "react";

import "./workflow.css";
import { formatDateTime } from "../../app/i18n";
import { navigate, useLocation } from "../../app/location";
import {
  Banner,
  Breadcrumb,
  Button,
  Chip,
  type Column,
  Skeleton,
  Table,
} from "../../ds/components";
import { useWorkflowApi } from "./api-context";
import {
  DecisionButtons,
  DecisionPanel,
  type DecisionNote,
  noteBanner,
  useDecision,
} from "./decision-panel";
import { FailurePanel } from "./failure-panel";
import { t } from "./messages";
import { requestPath, REQUESTS_PATH } from "./paths";
import { effectText, isOpen, isPolled, isRunning, requestNumber, StateChip } from "./status";
import {
  type RequestAlert,
  type RequestDecision,
  type RequestDetail,
  type RequestItem,
  WorkflowError,
} from "./types";
import { asWorkflowError, useAsync } from "./use-async";

/** A running request re-reads itself so the page follows the result. */
export const RUNNING_POLL_MS = 3000;

/** The request id from `/requests/:id`; empty when the path has no id. */
export function requestIdOf(pathname: string): string {
  const rest = pathname.slice(REQUESTS_PATH.length).replace(/^\//, "");
  try {
    return decodeURIComponent(rest.split("/")[0] ?? "");
  } catch {
    return "";
  }
}

export function RequestPage() {
  const api = useWorkflowApi();
  const loc = useLocation();
  const id = requestIdOf(loc.pathname);
  const [running, setRunning] = useState(false);
  const detail = useAsync(
    useCallback((s: AbortSignal) => api.getRequest(id, s), [api, id]),
    running ? RUNNING_POLL_MS : undefined,
  );
  const [note, setNote] = useState<DecisionNote | null>(null);

  const crumbs = (last: string) => [{ label: t("title"), to: REQUESTS_PATH }, { label: last }];

  if (detail.state.status === "loading") {
    return (
      <div className="diq-page">
        <Breadcrumb label={t("crumbsLabel")} items={crumbs(t("crumbRequest"))} />
        <h1 className="diq-page__title">{t("loadingRequest")}</h1>
        <Skeleton rows={8} label={t("loadingRequest")} />
      </div>
    );
  }
  if (detail.state.status === "failed") {
    const notFound = detail.state.error.kind === "not_found";
    return (
      <div className="diq-page">
        <Breadcrumb
          label={t("crumbsLabel")}
          items={crumbs(notFound ? t("notFoundTitle") : t("crumbRequest"))}
        />
        <h1 className="diq-page__title">{notFound ? t("notFoundTitle") : t("title")}</h1>
        <div className="wf-gap">
          <FailurePanel
            error={detail.state.error}
            title={t("errorRequestTitle")}
            onRetry={detail.reload}
          />
        </div>
      </div>
    );
  }
  const d = detail.state.value;
  const live = isPolled(d.request.state);
  if (live !== running) setRunning(live);
  return (
    <RequestView
      key={d.request.requestId}
      detail={d}
      stale={detail.refreshError !== null}
      note={note}
      setNote={setNote}
      reload={detail.reload}
      crumbs={crumbs(requestNumber(d.request.number))}
    />
  );
}

function RequestView({
  detail: d,
  stale,
  note,
  setNote,
  reload,
  crumbs,
}: {
  readonly detail: RequestDetail;
  readonly stale: boolean;
  readonly note: DecisionNote | null;
  readonly setNote: (n: DecisionNote | null) => void;
  readonly reload: () => void;
  readonly crumbs: { label: string; to?: string }[];
}) {
  const r = d.request;
  // The plan whose rows are on screen. Approve waits until it is the plan the decision would name.
  const [rowsHash, setRowsHash] = useState<string | null>(null);
  const decision = useDecision(d, rowsHash === d.planHash, setNote, reload);
  const { cancel } = decision;
  const seenHash = useRef(d.planHash);
  // A new plan (after a refusal or a poll) is never adopted silently: say so, drop the pending
  // step-up verdict and go back to the first page of its rows.
  useEffect(() => {
    if (seenHash.current === d.planHash) return;
    seenHash.current = d.planHash;
    setRowsHash(null);
    cancel();
    setNote({ kind: r.canDecide ? "plan_changed" : "plan_updated" });
    navigate(window.location.pathname, { replace: true });
  }, [d.planHash, r.canDecide, cancel, setNote]);
  return (
    <div className="diq-page">
      <Breadcrumb label={t("crumbsLabel")} items={crumbs} />
      <header className="wf-head">
        <div>
          <h1 className="diq-page__title">{r.actionName}</h1>
          <p className="wf-sub">
            <span className="diq-mono">{requestNumber(r.number)}</span>
            {" · "}
            {t("raisedBy", { at: formatDateTime(r.submittedAt), by: r.requester.displayName })}
          </p>
        </div>
        <div>
          {r.canDecide && <DecisionButtons decision={decision} />}
          <Actions detail={d} reload={reload} />
        </div>
      </header>
      <div className="wf-chips">
        <StateChip state={r.state} outcome={d.outcome} />
        {isOpen(r.state) && r.planValidUntil !== null && (
          <Chip tone="muted">{t("validUntil", { at: formatDateTime(r.planValidUntil) })}</Chip>
        )}
      </div>
      {stale && (
        <div className="wf-gap">
          <Banner tone="warn" title={t("refreshFailed")} />
        </div>
      )}
      {note !== null && <div className="wf-gap">{noteBanner(note)}</div>}
      {d.outcome !== undefined && <OutcomeBanner outcome={d.outcome} />}
      {d.alert !== undefined && <AlertBanner id={r.requestId} alert={d.alert} reload={reload} />}
      {isRunning(r.state) && (
        <p className="wf-sub" role="status">
          {t("runningNote")}
        </p>
      )}
      <div className="wf-split wf-gap">
        <div className="wf-stack">
          <PlanCard detail={d} />
          <ObjectsCard key={d.planHash} detail={d} onShown={setRowsHash} />
        </div>
        <div className="wf-stack wf-stack--side">
          {r.canDecide && <DecisionPanel decision={decision} />}
          {!r.canDecide && isOpen(r.state) && r.canWithdraw && (
            <section className="wf-card">
              <h2>{t("waitingTitle")}</h2>
              <p>{t("waitingBody")}</p>
            </section>
          )}
          <WhyCard detail={d} />
          <section className="wf-card">
            <h2>{t("timelineTitle")}</h2>
            <ol className="wf-timeline">
              <li>
                <strong>{t("timelineSubmitted", { by: r.requester.displayName })}</strong>
                <span className="diq-mono wf-sub-line">{formatDateTime(r.submittedAt)}</span>
              </li>
              {d.decisions.map((e, i) => (
                <li key={`${e.decidedAt}-${i}`}>
                  <strong>{decisionTitle(e)}</strong>
                  <span className="diq-mono wf-sub-line">{formatDateTime(e.decidedAt)}</span>
                  {e.comment !== null && <span>{e.comment}</span>}
                </li>
              ))}
            </ol>
          </section>
          <section className="wf-card">
            <h2>{t("auditTitle")}</h2>
            <p>
              {t("operation")} <span className="diq-mono">{r.linkedOperationId}</span>
            </p>
          </section>
        </div>
      </div>
    </div>
  );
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

/** The result line of a closed request. The counts of failed items are not in the contract, so none are shown. */
function OutcomeBanner({ outcome }: { readonly outcome: NonNullable<RequestDetail["outcome"]> }) {
  const tone = outcome === "completed" ? "info" : outcome === "partial" ? "warn" : "crit";
  const [title, body] =
    outcome === "completed"
      ? [t("outcomeCompleted"), t("outcomeCompletedBody")]
      : outcome === "partial"
        ? [t("outcomePartial"), t("outcomePartialBody")]
        : outcome === "failed"
          ? [t("outcomeFailed"), t("outcomeFailedBody")]
          : [outcome, ""];
  return (
    <div className="wf-gap">
      <Banner tone={tone} title={title}>
        {body}
      </Banner>
    </div>
  );
}

function alertTitle(c: RequestAlert["class"]): string {
  switch (c) {
    case "item_failed":
      return t("alertItemFailed");
    case "run_failed":
      return t("alertRunFailed");
    case "not_executed":
      return t("alertNotExecuted");
    case "run_cancelled":
      return t("alertRunCancelled");
    default:
      // An open enum: a class this client does not know shows as it came.
      return c;
  }
}

/** The viewer's own failed-change alert. Counts show only when the server sent them. */
function AlertBanner({
  id,
  alert,
  reload,
}: {
  readonly id: string;
  readonly alert: RequestAlert;
  readonly reload: () => void;
}) {
  const api = useWorkflowApi();
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState<WorkflowError | null>(null);

  async function acknowledge() {
    setBusy(true);
    setFailed(null);
    try {
      await api.acknowledgeAlert(id);
      reload();
    } catch (e) {
      setFailed(asWorkflowError(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="wf-gap">
      <Banner
        tone={alert.acknowledged ? "info" : "crit"}
        title={alertTitle(alert.class)}
        actions={
          alert.acknowledged ? undefined : (
            <Button loading={busy} onClick={() => void acknowledge()}>
              {t("alertAcknowledge")}
            </Button>
          )
        }
      >
        {t("alertRaised", { at: formatDateTime(alert.raisedAt) })}
        {alert.counts !== undefined && <> {t("alertCounts", { ...alert.counts })}</>}
        {alert.acknowledged && <> {t("alertAcknowledged")}</>}
      </Banner>
      {failed !== null && <ActionFailure error={failed} />}
    </div>
  );
}

/** A refused write: the server's own sentence and the trace. */
function ActionFailure({ error }: { readonly error: WorkflowError }) {
  return (
    <div className="wf-gap">
      <Banner tone="crit" title={t("actionFailed")}>
        {error.detail ?? t("decisionFailedBody")}
        {error.traceId !== undefined && (
          <span className="diq-mono"> {t("traceId", { id: error.traceId })}</span>
        )}
      </Banner>
    </div>
  );
}

function Actions({
  detail: d,
  reload,
}: {
  readonly detail: RequestDetail;
  readonly reload: () => void;
}) {
  const api = useWorkflowApi();
  const id = d.request.requestId;
  const [confirming, setConfirming] = useState(false);
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState<WorkflowError | null>(null);

  async function run(call: () => Promise<RequestDetail>, done: (result: RequestDetail) => void) {
    setBusy(true);
    setFailed(null);
    try {
      done(await call());
    } catch (e) {
      setFailed(e instanceof WorkflowError ? e : new WorkflowError("failed"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div>
      <div className="wf-actions">
        {d.request.canWithdraw && !confirming && (
          <Button onClick={() => setConfirming(true)}>{t("withdraw")}</Button>
        )}
        {d.request.canResubmit && (
          <Button
            variant="primary"
            loading={busy}
            // Resubmitting opens a new request linked to this one; the page follows it.
            onClick={() =>
              void run(
                () => api.resubmit(id),
                (n) => navigate(requestPath(n.request.requestId)),
              )
            }
          >
            {t("resubmitButton")}
          </Button>
        )}
        {d.request.canRetryFailedItems && (
          <Button
            variant="primary"
            loading={busy}
            // The retry opens a new request linked to this one; the page follows it.
            onClick={() =>
              void run(
                () => api.retryFailed(id),
                (n) => navigate(requestPath(n.request.requestId)),
              )
            }
          >
            {t("retryButton")}
          </Button>
        )}
      </div>
      {confirming && (
        <div className="wf-gap">
          <Banner
            tone="warn"
            title={t("withdrawTitle")}
            actions={
              <>
                <Button
                  loading={busy}
                  autoFocus
                  onClick={() =>
                    void run(
                      () => api.withdraw(id),
                      () => {
                        setConfirming(false);
                        reload();
                      },
                    )
                  }
                >
                  {t("withdraw")}
                </Button>
                <Button onClick={() => setConfirming(false)}>{t("keep")}</Button>
              </>
            }
          >
            {t("withdrawBody")}
          </Banner>
        </div>
      )}
      {failed !== null && <ActionFailure error={failed} />}
    </div>
  );
}

function PlanCard({ detail: d }: { readonly detail: RequestDetail }) {
  const open = isOpen(d.request.state);
  const until = d.request.planValidUntil;
  return (
    <section className="wf-card">
      <h2>
        {open
          ? t("planOpenTitle")
          : d.request.state === "awaiting_run"
            ? t("planAwaitingTitle")
            : t("planDoneTitle")}
      </h2>
      {open && <p>{t("planOpenSub")}</p>}
      <dl className="wf-impact">
        {d.planCounts.map((p) => (
          <Fragment key={p.effect}>
            <dt>{effectText(p.effect)}</dt>
            <dd className="diq-mono">{p.count}</dd>
          </Fragment>
        ))}
        <dt className={d.irreversibleCount > 0 ? "wf-warn" : undefined}>
          {t("effectIrreversible")}
        </dt>
        <dd className={d.irreversibleCount > 0 ? "wf-warn" : undefined}>
          {t("irreversibleLine", { n: d.irreversibleCount })}
        </dd>
        <dt className={d.blockedCount > 0 ? "wf-warn" : undefined}>{t("effectBlocked")}</dt>
        <dd className={d.blockedCount > 0 ? "wf-warn" : undefined}>
          {t("blockedLine", { n: d.blockedCount })}
        </dd>
        {until !== null && (
          <>
            <dt>{t("validUntilLabel")}</dt>
            <dd className="diq-mono">{formatDateTime(until)}</dd>
          </>
        )}
      </dl>
    </section>
  );
}

/** The plan's rows. Keyed by plan hash by the caller, so rows of an older plan are never shown. */
function ObjectsCard({
  detail: d,
  onShown,
}: {
  readonly detail: RequestDetail;
  readonly onShown: (planHash: string) => void;
}) {
  const api = useWorkflowApi();
  const loc = useLocation();
  const id = d.request.requestId;
  const cursor = loc.search.get("items") ?? "";
  const items = useAsync(
    useCallback((s: AbortSignal) => api.listItems(id, cursor, s), [api, id, cursor]),
    isPolled(d.request.state) ? RUNNING_POLL_MS : undefined,
  );
  const ready = items.state.status === "ready";
  useEffect(() => {
    if (ready) onShown(d.planHash);
  }, [ready, d.planHash, onShown]);
  const go = (next: string) =>
    navigate(`${loc.pathname}${next === "" ? "" : `?items=${encodeURIComponent(next)}`}`);
  const rows = items.state.status === "ready" ? items.state.value.items : [];
  // A column the plan has no value for, on any row of the page, is left out.
  const textColumn = (
    key: "userPrincipalName" | "container",
    header: string,
  ): Column<RequestItem>[] =>
    rows.some((r) => r[key] !== null)
      ? [
          {
            key,
            header,
            mono: true,
            wrap: true,
            cell: (r) => <span className="wf-long">{r[key]}</span>,
          },
        ]
      : [];
  const columns: Column<RequestItem>[] = [
    {
      key: "name",
      header: t("colObject"),
      rowHeader: true,
      wrap: true,
      cell: (r) => r.targetName,
      title: (r) => r.targetName,
    },
    ...textColumn("userPrincipalName", t("colUpn")),
    ...textColumn("container", t("colContainer")),
    {
      key: "effect",
      header: t("colEffect"),
      cell: (r) => (
        <>
          <Chip tone={r.blocked ? "warn" : "muted"}>
            {r.blocked ? t("effectBlocked") : effectText(r.effect)}
          </Chip>
          {r.irreversible && <Chip tone="warn">{t("effectIrreversible")}</Chip>}
        </>
      ),
    },
    {
      key: "note",
      header: t("colNote"),
      cell: (r) => r.blockedReason ?? "",
      title: (r) => r.blockedReason ?? "",
    },
  ];
  return (
    <section className="wf-card">
      <h2>{t("objectsTitle", { n: d.request.itemCount })}</h2>
      {items.state.status === "loading" && <Skeleton rows={6} label={t("loading")} />}
      {items.state.status === "failed" && (
        <FailurePanel
          error={items.state.error}
          title={t("errorRequestTitle")}
          onRetry={items.reload}
        />
      )}
      {items.state.status === "ready" && (
        <>
          <div className="wf-scroll">
            <Table
              caption={t("objectsCaption")}
              columns={columns}
              rows={items.state.value.items}
              rowKey={(r) => String(r.index)}
            />
          </div>
          <nav className="wf-pager" aria-label={t("objectsCaption")}>
            <span>{t("itemsPageInfo", { n: items.state.value.items.length })}</span>
            <div className="wf-pager__btns">
              {cursor !== "" && <Button onClick={() => go("")}>{t("firstPage")}</Button>}
              {items.state.value.nextCursor !== null && (
                <Button
                  onClick={() =>
                    go(items.state.status === "ready" ? (items.state.value.nextCursor ?? "") : "")
                  }
                >
                  {t("nextPage")}
                </Button>
              )}
            </div>
          </nav>
        </>
      )}
    </section>
  );
}

function WhyCard({ detail: d }: { readonly detail: RequestDetail }) {
  const r = d.request;
  return (
    <section className="wf-card">
      <h2>{t("whyTitle")}</h2>
      <dl className="wf-impact">
        <dt>{t("factRequestedBy")}</dt>
        <dd>{r.requester.displayName}</dd>
        <dt>{t("factRaised")}</dt>
        <dd className="diq-mono">{formatDateTime(r.submittedAt)}</dd>
        <dt>{t("factKind")}</dt>
        <dd>{r.actionName}</dd>
        <dt>{t("factObjects")}</dt>
        <dd className="diq-mono">{r.itemCount}</dd>
        <dt>{t("factStage")}</dt>
        <dd>{r.stage.name}</dd>
        <dt>{t("factApprovers")}</dt>
        <dd>{r.assignees.map((a) => a.displayName).join(", ")}</dd>
        {r.stage.whyAssigned !== undefined && (
          <>
            <dt>{t("factWhyAssigned")}</dt>
            <dd>{r.stage.whyAssigned}</dd>
          </>
        )}
        {d.definitionName !== null && (
          <>
            <dt>{t("factDefinition")}</dt>
            <dd>
              {d.definitionVersion === null
                ? d.definitionName
                : t("definitionVersioned", {
                    name: d.definitionName,
                    version: d.definitionVersion,
                  })}
            </dd>
          </>
        )}
        {d.externalTicket !== null && (
          <>
            <dt>{t("factTicket")}</dt>
            <dd className="diq-mono">{d.externalTicket}</dd>
          </>
        )}
      </dl>
    </section>
  );
}
