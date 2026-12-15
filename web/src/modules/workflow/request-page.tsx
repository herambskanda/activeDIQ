import { Fragment, useCallback, useState } from "react";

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
import { DecisionPanel, type DecisionNote, noteBanner } from "./decision-panel";
import { FailurePanel } from "./failure-panel";
import { t } from "./messages";
import { REQUESTS_PATH } from "./paths";
import { StateChip } from "./status";
import type { RequestDetail, RequestItem } from "./types";
import { WorkflowError } from "./types";
import { useAsync } from "./use-async";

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
        <Breadcrumb label={t("crumbsLabel")} items={crumbs(id)} />
        <h1 className="diq-page__title">{t("loadingRequest")}</h1>
        <Skeleton rows={8} label={t("loadingRequest")} />
      </div>
    );
  }
  if (detail.state.status === "failed") {
    const notFound = detail.state.error.kind === "not_found";
    return (
      <div className="diq-page">
        <Breadcrumb label={t("crumbsLabel")} items={crumbs(notFound ? t("notFoundTitle") : id)} />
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
  if ((d.state === "running") !== running) setRunning(d.state === "running");
  return (
    <RequestView
      key={d.id}
      detail={d}
      note={note}
      setNote={setNote}
      reload={detail.reload}
      crumbs={crumbs(d.number)}
    />
  );
}

function RequestView({
  detail: d,
  note,
  setNote,
  reload,
  crumbs,
}: {
  readonly detail: RequestDetail;
  readonly note: DecisionNote | null;
  readonly setNote: (n: DecisionNote | null) => void;
  readonly reload: () => void;
  readonly crumbs: { label: string; to?: string }[];
}) {
  const open = d.state === "waiting";
  const decided = d.viewer.canDecide;
  return (
    <div className="diq-page">
      <Breadcrumb label={t("crumbsLabel")} items={crumbs} />
      <header className="wf-head">
        <div>
          <h1 className="diq-page__title">{d.title}</h1>
          <p className="wf-sub">
            <span className="diq-mono">{d.number}</span>
            {" - "}
            {t("raisedBy", { at: formatDateTime(d.raisedAt), by: d.requestedBy })}
          </p>
        </div>
        <Actions detail={d} reload={reload} />
      </header>
      <div className="wf-chips">
        <StateChip state={d.state} />
        {open && d.planValidUntil !== undefined && (
          <Chip tone="muted">{t("validUntil", { at: formatDateTime(d.planValidUntil) })}</Chip>
        )}
      </div>
      {note !== null && <div className="wf-gap">{noteBanner(note)}</div>}
      {d.outcome !== undefined && (
        <div className="wf-gap">
          <Banner tone={d.outcome.tone === "ok" ? "info" : d.outcome.tone} title={d.outcome.title}>
            {d.outcome.text}
          </Banner>
        </div>
      )}
      {d.state === "running" && (
        <p className="wf-sub" role="status">
          {t("runningNote")}
        </p>
      )}
      <div className="wf-split wf-gap">
        <div className="wf-stack">
          <PlanCard detail={d} />
          <ObjectsCard detail={d} />
        </div>
        <div className="wf-stack wf-stack--side">
          {decided && <DecisionPanel detail={d} onNote={setNote} onDecided={reload} />}
          {!decided && d.state === "waiting" && d.viewer.canWithdraw && (
            <section className="wf-card">
              <h2>{t("waitingTitle")}</h2>
              <p>{t("waitingBody")}</p>
            </section>
          )}
          <WhyCard detail={d} />
          <section className="wf-card">
            <h2>{t("timelineTitle")}</h2>
            <ol className="wf-timeline">
              {d.timeline.map((e) => (
                <li key={e.id}>
                  <strong>{e.title}</strong>
                  <span className="diq-mono wf-sub-line">{formatDateTime(e.at)}</span>
                  {e.text !== undefined && <span>{e.text}</span>}
                </li>
              ))}
            </ol>
          </section>
          {d.operationId !== undefined && (
            <section className="wf-card">
              <h2>{t("auditTitle")}</h2>
              <p>
                {t("operation")} <span className="diq-mono">{d.operationId}</span>
              </p>
            </section>
          )}
        </div>
      </div>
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
  const [confirming, setConfirming] = useState(false);
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState<WorkflowError | null>(null);
  const [retried, setRetried] = useState(false);

  async function run(call: () => Promise<void>, done: () => void) {
    setBusy(true);
    setFailed(null);
    try {
      await call();
      done();
      reload();
    } catch (e) {
      setFailed(e instanceof WorkflowError ? e : new WorkflowError("failed"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div>
      <div className="wf-actions">
        {d.viewer.canWithdraw && !confirming && (
          <Button onClick={() => setConfirming(true)}>{t("withdraw")}</Button>
        )}
        {d.viewer.canRetry && (
          <Button
            variant="primary"
            loading={busy}
            disabled={retried}
            onClick={() =>
              void run(
                () => api.retryFailed(d.id),
                () => setRetried(true),
              )
            }
          >
            {t("retryButton", { n: d.viewer.retryCount })}
          </Button>
        )}
      </div>
      {retried && (
        <p className="wf-sub" role="status">
          {t("retryStarted")}
        </p>
      )}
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
                      () => api.withdraw(d.id),
                      () => setConfirming(false),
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
      {failed !== null && (
        <div className="wf-gap">
          <Banner tone="crit" title={t("decisionFailed")}>
            {t("decisionFailedBody")}
          </Banner>
        </div>
      )}
    </div>
  );
}

function PlanCard({ detail: d }: { readonly detail: RequestDetail }) {
  const open = d.state === "waiting";
  return (
    <section className="wf-card">
      <h2>{open ? t("planOpenTitle") : t("planDoneTitle")}</h2>
      {open && <p>{t("planOpenSub")}</p>}
      <dl className="wf-impact">
        {d.effects.map((e) => (
          <Fragment key={e.label}>
            <dt className={e.tone === "warn" ? "wf-warn" : undefined}>{e.label}</dt>
            <dd className={e.tone === "warn" ? "wf-warn" : undefined}>{e.summary}</dd>
          </Fragment>
        ))}
      </dl>
    </section>
  );
}

function ObjectsCard({ detail: d }: { readonly detail: RequestDetail }) {
  const api = useWorkflowApi();
  const loc = useLocation();
  const cursor = loc.search.get("items") ?? "";
  const items = useAsync(
    useCallback((s: AbortSignal) => api.listItems(d.id, cursor, s), [api, d.id, cursor]),
    d.state === "running" ? RUNNING_POLL_MS : undefined,
  );
  const go = (next: string) =>
    navigate(`${loc.pathname}${next === "" ? "" : `?items=${encodeURIComponent(next)}`}`);
  const columns: Column<RequestItem>[] = [
    {
      key: "name",
      header: t("colObject"),
      rowHeader: true,
      cell: (r) => (
        <>
          {r.name}
          <span className="wf-sub-line diq-mono">{r.identifier}</span>
        </>
      ),
      title: (r) => r.name,
    },
    { key: "upn", header: t("colUpn"), mono: true, cell: (r) => r.upn, title: (r) => r.upn },
    {
      key: "container",
      header: t("colContainer"),
      mono: true,
      cell: (r) => r.container,
      title: (r) => r.container,
    },
    {
      key: "effect",
      header: t("colEffect"),
      cell: (r) => <Chip tone={r.effect.tone}>{r.effect.label}</Chip>,
    },
  ];
  return (
    <section className="wf-card">
      <h2>{t("objectsTitle", { noun: d.objectNoun, n: d.objectCount })}</h2>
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
          <Table
            caption={t("objectsCaption")}
            columns={columns}
            rows={items.state.value.items}
            rowKey={(r) => r.id}
          />
          <nav className="wf-pager" aria-label={t("objectsCaption")}>
            <span>{t("pageInfo", { total: items.state.value.total })}</span>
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
  return (
    <section className="wf-card">
      <h2>{t("whyTitle")}</h2>
      <dl className="wf-impact">
        <dt>{t("factRequestedBy")}</dt>
        <dd>{d.requestedBy}</dd>
        <dt>{t("factRaised")}</dt>
        <dd className="diq-mono">{formatDateTime(d.raisedAt)}</dd>
        <dt>{t("factKind")}</dt>
        <dd>{d.kind}</dd>
        <dt>{t("factObjects")}</dt>
        <dd className="diq-mono">{d.objectCount}</dd>
        <dt>{t("factApprovers")}</dt>
        <dd>{d.approvers}</dd>
        <dt>{t("factWhyYou")}</dt>
        <dd>{d.whyYou}</dd>
      </dl>
    </section>
  );
}
