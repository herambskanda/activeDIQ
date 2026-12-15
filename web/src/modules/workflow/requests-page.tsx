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
  TextInput,
  type DataGridColumn,
} from "../../ds/components";
import { useWorkflowApi } from "./api-context";
import { FailurePanel } from "./failure-panel";
import { t } from "./messages";
import { requestPath, REQUESTS_PATH } from "./paths";
import { formatQuery, PAGE_SIZES, parseQuery } from "./query";
import { stateText, StateChip } from "./status";
import type {
  Box,
  RequestList,
  RequestListQuery,
  RequestSummary,
  SortKey,
  WorkflowSettings,
} from "./types";
import { useAsync } from "./use-async";

/** The server-side sort: a header button flips the direction, a new column starts descending by date, else ascending. */
function nextSort(q: RequestListQuery, key: SortKey): Pick<RequestListQuery, "sort" | "order"> {
  if (q.sort === key) return { sort: key, order: q.order === "asc" ? "desc" : "asc" };
  return { sort: key, order: key === "raisedAt" ? "desc" : "asc" };
}

export function RequestsPage() {
  const api = useWorkflowApi();
  const loc = useLocation();
  const search = loc.search.toString();
  const query = useMemo(() => parseQuery(new URLSearchParams(search)), [search]);
  const settings = useAsync(useCallback((s: AbortSignal) => api.getSettings(s), [api]));
  const list = useAsync(useCallback((s: AbortSignal) => api.listRequests(query, s), [api, query]));

  const go = (next: Partial<RequestListQuery>) =>
    navigate(`${REQUESTS_PATH}${formatQuery({ ...query, cursor: "", ...next })}`);

  const retry = () => {
    settings.reload();
    list.reload();
  };

  const counts = list.state.status === "ready" ? list.state.value.counts : undefined;
  const sub =
    counts !== undefined && counts.approve > 0
      ? t("introWaiting", { n: counts.approve })
      : t("intro");

  const head = (
    <header className="wf-head">
      <div>
        <h1 className="diq-page__title">{t("title")}</h1>
        <p className="wf-sub">{sub}</p>
      </div>
    </header>
  );

  if (settings.state.status === "ready" && !settings.state.value.enabled) {
    return (
      <div className="diq-page">
        {head}
        <ChangeBanner settings={settings.state.value} />
        <div className="wf-gap">
          <StatePanel title={t("offTitle")}>
            <p>{t("offBody")}</p>
          </StatePanel>
        </div>
      </div>
    );
  }

  const label = (box: Box, text: string) =>
    counts === undefined ? text : t("tabWithCount", { label: text, n: counts[box] ?? 0 });
  const tabs = [
    { id: "approve", text: t("boxApprove") },
    { id: "mine", text: t("boxMine") },
    ...(counts?.all !== undefined ? [{ id: "all", text: t("boxAll") }] : []),
  ];

  return (
    <div className="diq-page">
      {head}
      {settings.state.status === "ready" && <ChangeBanner settings={settings.state.value} />}
      <Tabs
        label={t("boxesLabel")}
        value={query.box}
        onChange={(id) => go({ box: id as Box, state: "", kind: "", requestedBy: "" })}
        tabs={tabs.map((x) => ({
          id: x.id,
          label: label(x.id as Box, x.text),
          panel: (
            <ListBody list={list.state} query={query} go={go} onRetry={retry} box={x.id as Box} />
          ),
        }))}
      />
    </div>
  );
}

function ChangeBanner({ settings }: { readonly settings: WorkflowSettings }) {
  const c = settings.change;
  if (c === undefined) return null;
  return (
    <div className="wf-gap">
      <Banner
        tone={c.enabled ? "info" : "warn"}
        title={c.enabled ? t("changedOn") : t("changedOff")}
      >
        {t("changedBody", { by: c.by, at: formatDateTime(c.at) })}
        {!c.enabled && c.closedRequests > 0 && <> {t("changedClosed", { n: c.closedRequests })}</>}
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
  readonly list: ReturnType<typeof useAsync<RequestList>>["state"];
  readonly query: RequestListQuery;
  readonly go: Go;
  readonly onRetry: () => void;
  readonly box: Box;
}) {
  if (list.status === "loading") return <Skeleton rows={6} label={t("loading")} />;
  if (list.status === "failed")
    return <FailurePanel error={list.error} title={t("errorListTitle")} onRetry={onRetry} />;
  const data = list.value;
  const filtered =
    query.q !== "" || query.state !== "" || query.kind !== "" || query.requestedBy !== "";
  const toolbar = <Toolbar data={data} query={query} go={go} />;

  if (data.items.length === 0 && !filtered && query.cursor === "") {
    const [title, body] =
      box === "approve"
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
              <Button onClick={() => go({ q: "", state: "", kind: "", requestedBy: "" })}>
                {t("clearFilters")}
              </Button>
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
      key: "number",
      header: t("colNumber"),
      mono: true,
      sortable: true,
      cell: (r) => <Link to={requestPath(r.id)}>{r.number}</Link>,
    },
    {
      key: "title",
      header: t("colWhat"),
      sortable: true,
      cell: (r) => (
        <>
          <span className="wf-clip">{r.title}</span>
          <span className="wf-sub-line">{r.kind}</span>
        </>
      ),
      title: (r) => r.title,
    },
    {
      key: "state",
      header: t("colState"),
      sortable: true,
      cell: (r) => <StateChip state={r.state} />,
    },
    { key: "requestedBy", header: t("colBy"), sortable: true, cell: (r) => r.requestedBy },
    {
      key: "raisedAt",
      header: t("colRaised"),
      sortable: true,
      cell: (r) => formatDateTime(r.raisedAt),
    },
  ];
  return (
    <>
      {toolbar}
      <DataGrid
        caption={`${t("tableCaption")}, ${t("pageInfo", { total: data.total })}`}
        columns={columns}
        rows={data.items}
        rowKey={(r) => r.id}
        sort={{ key: query.sort, dir: query.order }}
        onSort={(k) => go(nextSort(query, k as SortKey))}
        onRowActivate={(r) => navigate(requestPath(r.id))}
      />
      <Pager data={data} query={query} go={go} />
    </>
  );
}

function Toolbar({
  data,
  query,
  go,
}: {
  readonly data: RequestList;
  readonly query: RequestListQuery;
  readonly go: Go;
}) {
  return (
    <div className="wf-toolbar">
      <TextInput
        label={t("search")}
        type="search"
        // a changed search starts again at the first page; typing is debounced by the commit on blur or Enter
        defaultValue={query.q}
        key={query.q}
        onKeyDown={(e) => {
          if (e.key === "Enter") go({ q: e.currentTarget.value.trim() });
        }}
        onBlur={(e) => {
          if (e.currentTarget.value.trim() !== query.q) go({ q: e.currentTarget.value.trim() });
        }}
      />
      <Select
        label={t("filterState")}
        placeholder={t("anyState")}
        value={query.state}
        options={data.facets.states.map((s) => ({ value: s, label: stateText(s) }))}
        onChange={(v) => go({ state: v })}
      />
      <Select
        label={t("filterKind")}
        placeholder={t("anyKind")}
        value={query.kind}
        options={data.facets.kinds.map((k) => ({ value: k, label: k }))}
        onChange={(v) => go({ kind: v })}
      />
      <Select
        label={t("filterBy")}
        placeholder={t("anyone")}
        value={query.requestedBy}
        options={data.facets.requesters.map((k) => ({ value: k, label: k }))}
        onChange={(v) => go({ requestedBy: v })}
      />
    </div>
  );
}

function Pager({
  data,
  query,
  go,
}: {
  readonly data: RequestList;
  readonly query: RequestListQuery;
  readonly go: Go;
}) {
  return (
    <nav className="wf-pager" aria-label={t("pageInfo", { total: data.total })}>
      <span>{t("pageInfo", { total: data.total })}</span>
      <div className="wf-pager__btns">
        <Select
          label={t("rowsPerPage")}
          value={String(query.limit)}
          options={PAGE_SIZES.map((n) => ({ value: String(n), label: t("perPage", { n }) }))}
          onChange={(v) => go({ limit: Number(v) as RequestListQuery["limit"] })}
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
