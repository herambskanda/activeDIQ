import { useCallback, useMemo } from "react";

import "./workflow.css";
import { formatDateTime } from "../../app/i18n";
import { navigate, useLocation } from "../../app/location";
import {
  Banner,
  Button,
  Link,
  Select,
  Skeleton,
  StatePanel,
  DataGrid,
  Tabs,
  type DataGridColumn,
} from "../../ds/components";
import { useWorkflowApi } from "./api-context";
import { FailurePanel } from "./failure-panel";
import { t } from "./messages";
import { requestPath, REQUESTS_PATH } from "./paths";
import { formatQuery, PAGE_SIZES, parseQuery, PRIORITIES, STATES } from "./query";
import { StateChip, stateText } from "./status";
import type {
  Box,
  PriorityFilter,
  RequestListQuery,
  RequestPage as RequestPageData,
  RequestSummary,
  StateFilter,
  WorkflowSettings,
} from "./types";
import { type Loaded, useAsync } from "./use-async";

/** How long the server keeps the last switch change worth a banner (plan section 14). */
const CHANGE_BANNER_DAYS = 14;

export function RequestsPage() {
  const api = useWorkflowApi();
  const loc = useLocation();
  const search = loc.search.toString();
  const query = useMemo(() => parseQuery(new URLSearchParams(search)), [search]);
  // The switch is workflow.admin's to read; anyone else is refused and simply gets no banner.
  const settings = useAsync(useCallback((s: AbortSignal) => api.getSettings(s), [api]));
  const counts = useAsync(useCallback((s: AbortSignal) => api.getCounts(s), [api]));
  const list = useAsync(useCallback((s: AbortSignal) => api.listRequests(query, s), [api, query]));

  const go = (next: Partial<RequestListQuery>) =>
    navigate(`${REQUESTS_PATH}${formatQuery({ ...query, cursor: "", ...next })}`);

  const retry = () => {
    settings.reload();
    counts.reload();
    list.reload();
  };

  const c = counts.state.status === "ready" ? counts.state.value : undefined;
  const sub =
    c !== undefined && c.toApprove > 0 ? t("introWaiting", { n: c.toApprove }) : t("intro");

  const head = (
    <header className="wf-head">
      <div>
        <h1 className="diq-page__title">{t("title")}</h1>
        <p className="wf-sub">{sub}</p>
      </div>
    </header>
  );
  const banner = settings.state.status === "ready" && (
    <ChangeBanner settings={settings.state.value} />
  );

  const off =
    (list.state.status === "failed" && list.state.error.kind === "workflows_off") ||
    (settings.state.status === "ready" && !settings.state.value.enabled);
  if (off) {
    return (
      <div className="diq-page">
        {head}
        {banner}
        <div className="wf-gap">
          <StatePanel title={t("offTitle")}>
            <p>{t("offBody")}</p>
          </StatePanel>
        </div>
      </div>
    );
  }

  const label = (box: Box, text: string) => {
    const n =
      c === undefined
        ? undefined
        : box === "to-approve"
          ? c.toApprove
          : box === "mine"
            ? c.mine
            : c.all;
    return n === undefined ? text : t("tabWithCount", { label: text, n });
  };
  const tabs: { id: Box; text: string }[] = [
    { id: "to-approve", text: t("boxApprove") },
    { id: "mine", text: t("boxMine") },
    ...(c?.all !== undefined ? [{ id: "all" as const, text: t("boxAll") }] : []),
  ];

  return (
    <div className="diq-page">
      {head}
      {banner}
      <Tabs
        label={t("boxesLabel")}
        value={query.box}
        onChange={(id) => go({ box: id as Box, state: "", priority: "" })}
        tabs={tabs.map((x) => ({
          id: x.id,
          label: label(x.id, x.text),
          panel: <ListBody list={list.state} query={query} go={go} onRetry={retry} box={x.id} />,
        }))}
      />
    </div>
  );
}

function ChangeBanner({ settings }: { readonly settings: WorkflowSettings }) {
  const c = settings.lastChange;
  if (c === undefined) return null;
  const age = Date.now() - new Date(c.at).getTime();
  if (age > CHANGE_BANNER_DAYS * 24 * 3600 * 1000) return null;
  const on = c.direction === "on";
  return (
    <div className="wf-gap">
      <Banner tone={on ? "info" : "warn"} title={on ? t("changedOn") : t("changedOff")}>
        {t("changedBody", { by: c.actorDisplayName, at: formatDateTime(c.at) })}
        {!on && c.drainedCount > 0 && <> {t("changedClosed", { n: c.drainedCount })}</>}
      </Banner>
    </div>
  );
}

type Go = (next: Partial<RequestListQuery>) => void;

function ListBody({
  list,
  query,
  go,
  onRetry,
  box,
}: {
  readonly list: Loaded<RequestPageData>;
  readonly query: RequestListQuery;
  readonly go: Go;
  readonly onRetry: () => void;
  readonly box: Box;
}) {
  if (list.status === "loading") return <Skeleton rows={6} label={t("loading")} />;
  if (list.status === "failed")
    return <FailurePanel error={list.error} title={t("errorListTitle")} onRetry={onRetry} />;
  const data = list.value;
  const filtered = query.state !== "" || query.priority !== "";
  const toolbar = <Toolbar query={query} go={go} />;

  if (data.items.length === 0 && !filtered && query.cursor === "") {
    const [title, body] =
      box === "to-approve"
        ? [t("emptyApproveTitle"), t("emptyApproveBody")]
        : box === "mine"
          ? [t("emptyMineTitle"), t("emptyMineBody")]
          : [t("emptyAllTitle"), t("emptyAllBody")];
    return (
      <StatePanel title={title}>
        <p>{body}</p>
      </StatePanel>
    );
  }
  if (data.items.length === 0) {
    return (
      <>
        {toolbar}
        <StatePanel
          title={t("noMatchTitle")}
          actions={
            filtered ? (
              <Button onClick={() => go({ state: "", priority: "" })}>{t("clearFilters")}</Button>
            ) : undefined
          }
        >
          <p>{t("noMatchBody")}</p>
        </StatePanel>
      </>
    );
  }

  const columns: DataGridColumn<RequestSummary>[] = [
    {
      key: "action",
      header: t("colWhat"),
      width: 44,
      cell: (r) => (
        <>
          <Link to={requestPath(r.requestId)}>{r.actionName}</Link>
          <span className="wf-sub-line">{t("stageLine", { name: r.stage.name })}</span>
        </>
      ),
      title: (r) => r.actionName,
    },
    {
      key: "items",
      header: t("colItems"),
      mono: true,
      align: "end",
      width: 8,
      cell: (r) => r.itemCount,
    },
    {
      key: "state",
      header: t("colState"),
      width: 22,
      cell: (r) => <StateChip state={r.state} />,
    },
    { key: "by", header: t("colBy"), width: 20, cell: (r) => r.requester.displayName },
    {
      key: "submitted",
      header: t("colRaised"),
      width: 28,
      cell: (r) => formatDateTime(r.submittedAt),
    },
  ];
  return (
    <>
      {toolbar}
      <div className="wf-list">
        <DataGrid
          caption={`${t("tableCaption")}, ${t("pageInfo", { n: data.items.length })}`}
          columns={columns}
          rows={data.items}
          rowKey={(r) => r.requestId}
          onRowActivate={(r) => navigate(requestPath(r.requestId))}
        />
      </div>
      <Pager data={data} query={query} go={go} />
    </>
  );
}

const PRIORITY_TEXT = {
  low: () => t("priorityLow"),
  normal: () => t("priorityNormal"),
  high: () => t("priorityHigh"),
  urgent: () => t("priorityUrgent"),
} as const;

function Toolbar({ query, go }: { readonly query: RequestListQuery; readonly go: Go }) {
  return (
    <div className="wf-toolbar">
      <Select
        label={t("filterState")}
        placeholder={t("anyState")}
        value={query.state}
        options={STATES.map((s) => ({ value: s, label: stateText(s) }))}
        onChange={(v) => go({ state: v as StateFilter })}
      />
      <Select
        label={t("filterPriority")}
        placeholder={t("anyPriority")}
        value={query.priority}
        options={PRIORITIES.map((p) => ({ value: p, label: PRIORITY_TEXT[p]() }))}
        onChange={(v) => go({ priority: v as PriorityFilter })}
      />
    </div>
  );
}

function Pager({
  data,
  query,
  go,
}: {
  readonly data: RequestPageData;
  readonly query: RequestListQuery;
  readonly go: Go;
}) {
  return (
    <nav className="wf-pager" aria-label={t("pageInfo", { n: data.items.length })}>
      <span>{t("pageInfo", { n: data.items.length })}</span>
      <div className="wf-pager__btns">
        <Select
          label={t("rowsPerPage")}
          value={String(query.limit)}
          options={PAGE_SIZES.map((n) => ({ value: String(n), label: t("perPage", { n }) }))}
          onChange={(v) => go({ limit: Number(v) })}
        />
        {query.cursor !== "" && (
          <Button onClick={() => go({ cursor: "" })}>{t("firstPage")}</Button>
        )}
        {data.nextCursor !== null && (
          <Button onClick={() => go({ cursor: data.nextCursor ?? "" })}>{t("nextPage")}</Button>
        )}
      </div>
    </nav>
  );
}
