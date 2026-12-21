import { useCallback, useEffect, useMemo, useState } from "react";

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
  type DataGridSort,
} from "../../ds/components";
import { AlertReductionBanner, withinBannerWindow } from "./alert-banner";
import { useWorkflowApi } from "./api-context";
import { FailurePanel } from "./failure-panel";
import { t } from "./messages";
import { requestPath, REQUESTS_PATH } from "./paths";
import { formatQuery, PAGE_SIZES, parseQuery, PRIORITIES, SEARCH_MAX, STATES } from "./query";
import { requestNumber, StateChip, stateText } from "./status";
import type {
  Box,
  PriorityFilter,
  RequestKind,
  RequestListQuery,
  RequestPage as RequestPageData,
  RequestSummary,
  Sort,
  SortKey,
  StateFilter,
  WorkflowSettings,
} from "./types";
import { type Loaded, useAsync } from "./use-async";

/** The pause in typing after which the search is sent. */
export const SEARCH_DEBOUNCE_MS = 300;

export function RequestsPage() {
  const api = useWorkflowApi();
  const loc = useLocation();
  const search = loc.search.toString();
  const query = useMemo(() => parseQuery(new URLSearchParams(search)), [search]);
  // The switch is workflow.admin's to read; anyone else is refused and simply gets no banner.
  const settings = useAsync(useCallback((s: AbortSignal) => api.getSettings(s), [api]));
  // Also workflow.admin's: a refusal means no banner. A failed read is not shown as "no change".
  const alertSettings = useAsync(useCallback((s: AbortSignal) => api.getAlertSettings(s), [api]));
  const counts = useAsync(useCallback((s: AbortSignal) => api.getCounts(s), [api]));
  const list = useAsync(useCallback((s: AbortSignal) => api.listRequests(query, s), [api, query]));

  // The kinds of the box outlive a reload, so the kind filter keeps its options while rows load.
  const [kinds, setKinds] = useState<readonly RequestKind[]>([]);
  const fresh = list.state.status === "ready" ? list.state.value.kinds : undefined;
  if (fresh !== undefined && fresh !== kinds) setKinds(fresh);

  const go = useCallback(
    (next: Partial<RequestListQuery>) =>
      navigate(`${REQUESTS_PATH}${formatQuery({ ...query, cursor: "", ...next })}`),
    [query],
  );

  const retry = () => {
    settings.reload();
    alertSettings.reload();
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
  const banner = (
    <>
      {settings.state.status === "ready" && <ChangeBanner settings={settings.state.value} />}
      {alertSettings.state.status === "ready" && (
        <AlertReductionBanner settings={alertSettings.state.value} />
      )}
    </>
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
            : box === "attention"
              ? c.attention
              : c.all;
    return n === undefined ? text : t("tabWithCount", { label: text, n });
  };
  const tabs: { id: Box; text: string }[] = [
    { id: "to-approve", text: t("boxApprove") },
    { id: "mine", text: t("boxMine") },
    // The server sends the count of unacknowledged failed changes; a link to the box keeps its tab.
    ...(c?.attention !== undefined || query.box === "attention"
      ? [{ id: "attention" as const, text: t("boxAttention") }]
      : []),
    ...(c?.all !== undefined ? [{ id: "all" as const, text: t("boxAll") }] : []),
  ];

  return (
    <div className="diq-page">
      {head}
      {banner}
      <Tabs
        label={t("boxesLabel")}
        value={query.box}
        onChange={(id) => go({ box: id as Box, state: "", priority: "", kind: "", q: "" })}
        tabs={tabs.map((x) => ({
          id: x.id,
          label: label(x.id, x.text),
          panel: (
            <ListBody
              list={list.state}
              kinds={kinds}
              query={query}
              go={go}
              onRetry={retry}
              box={x.id}
            />
          ),
        }))}
      />
    </div>
  );
}

function ChangeBanner({ settings }: { readonly settings: WorkflowSettings }) {
  const c = settings.lastChange;
  if (c === undefined) return null;
  if (!withinBannerWindow(c.at)) return null;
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
  kinds,
  query,
  go,
  onRetry,
  box,
}: {
  readonly list: Loaded<RequestPageData>;
  readonly kinds: readonly RequestKind[];
  readonly query: RequestListQuery;
  readonly go: Go;
  readonly onRetry: () => void;
  readonly box: Box;
}) {
  const filtered =
    query.state !== "" || query.priority !== "" || query.kind !== "" || query.q !== "";
  // A box with nothing in it has nothing to search or filter.
  const bare =
    list.status === "ready" && list.value.items.length === 0 && !filtered && query.cursor === "";

  // One tree for every state, so the search field keeps focus while the rows reload.
  return (
    <>
      {bare ? null : <Toolbar kinds={kinds} query={query} go={go} />}
      {list.status === "loading" ? (
        <Skeleton rows={6} label={t("loading")} />
      ) : list.status === "failed" ? (
        <FailurePanel error={list.error} title={t("errorListTitle")} onRetry={onRetry} />
      ) : bare ? (
        <EmptyBox box={box} />
      ) : list.value.items.length === 0 ? (
        <StatePanel
          title={t("noMatchTitle")}
          actions={
            filtered ? (
              <Button onClick={() => go({ state: "", priority: "", kind: "", q: "" })}>
                {t("clearFilters")}
              </Button>
            ) : undefined
          }
        >
          <p>{t("noMatchBody")}</p>
        </StatePanel>
      ) : (
        <Rows data={list.value} query={query} go={go} />
      )}
    </>
  );
}

function EmptyBox({ box }: { readonly box: Box }) {
  const [title, body] =
    box === "to-approve"
      ? [t("emptyApproveTitle"), t("emptyApproveBody")]
      : box === "mine"
        ? [t("emptyMineTitle"), t("emptyMineBody")]
        : box === "attention"
          ? [t("emptyAttentionTitle"), t("emptyAttentionBody")]
          : [t("emptyAllTitle"), t("emptyAllBody")];
  return (
    <StatePanel title={title}>
      <p>{body}</p>
    </StatePanel>
  );
}

const sortOf = (sort: Sort): DataGridSort =>
  sort.startsWith("-") ? { key: sort.slice(1), dir: "desc" } : { key: sort, dir: "asc" };

/** A second activation flips the order; a new column starts ascending, the date newest first. */
function nextSort(current: Sort, key: SortKey): Sort {
  if (current === key) return `-${key}`;
  if (current === `-${key}`) return key;
  return key === "submitted" ? `-${key}` : key;
}

function Rows({
  data,
  query,
  go,
}: {
  readonly data: RequestPageData;
  readonly query: RequestListQuery;
  readonly go: Go;
}) {
  // A column's key is the server's sort key where the server can sort by it.
  const columns: DataGridColumn<RequestSummary>[] = [
    {
      key: "number",
      header: t("colNumber"),
      mono: true,
      sortable: true,
      width: 20,
      cell: (r) => <Link to={requestPath(r.requestId)}>{requestNumber(r.number)}</Link>,
      title: (r) => requestNumber(r.number),
    },
    {
      key: "kind",
      header: t("colWhat"),
      sortable: true,
      width: 36,
      cell: (r) => (
        <>
          {r.actionName}
          <span className="wf-sub-line">{t("itemsLine", { n: r.itemCount })}</span>
        </>
      ),
      title: (r) => r.actionName,
    },
    {
      key: "state",
      header: t("colState"),
      sortable: true,
      width: 24,
      cell: (r) => <StateChip state={r.state} outcome={r.outcome} />,
    },
    { key: "by", header: t("colBy"), width: 20, cell: (r) => r.requester.displayName },
    {
      key: "submitted",
      header: t("colRaised"),
      sortable: true,
      width: 28,
      cell: (r) => formatDateTime(r.submittedAt),
    },
  ];
  return (
    <>
      <div className="wf-list">
        <DataGrid
          caption={`${t("tableCaption")}, ${t("pageInfo", { n: data.items.length, total: data.total })}`}
          columns={columns}
          rows={data.items}
          rowKey={(r) => r.requestId}
          sort={sortOf(query.sort)}
          onSort={(key) => go({ sort: nextSort(query.sort, key as SortKey) })}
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

function SearchBox({ value, go }: { readonly value: string; readonly go: Go }) {
  const [draft, setDraft] = useState(value);
  // The address bar wins when it changes by itself (Back, Clear filters, another box).
  const [seen, setSeen] = useState(value);
  if (seen !== value) {
    setSeen(value);
    if (draft.trim() !== value) setDraft(value);
  }
  useEffect(() => {
    if (draft.trim() === value) return;
    const id = window.setTimeout(() => go({ q: draft.trim() }), SEARCH_DEBOUNCE_MS);
    return () => window.clearTimeout(id);
  }, [draft, value, go]);
  return (
    <TextInput
      type="search"
      label={t("searchLabel")}
      placeholder={t("searchHint")}
      maxLength={SEARCH_MAX}
      value={draft}
      onChange={(e) => setDraft(e.target.value)}
    />
  );
}

function Toolbar({
  kinds,
  query,
  go,
}: {
  readonly kinds: readonly RequestKind[];
  readonly query: RequestListQuery;
  readonly go: Go;
}) {
  const options = kinds.map((k) => ({ value: k.actionId, label: k.actionName }));
  // A kind from the address bar that the box does not hold still shows as the chosen value.
  if (query.kind !== "" && !options.some((o) => o.value === query.kind))
    options.push({ value: query.kind, label: query.kind });
  return (
    <div className="wf-toolbar">
      <SearchBox value={query.q} go={go} />
      <Select
        label={t("filterState")}
        placeholder={t("anyState")}
        value={query.state}
        options={STATES.map((s) => ({ value: s, label: stateText(s) }))}
        onChange={(v) => go({ state: v as StateFilter })}
      />
      <Select
        label={t("filterKind")}
        placeholder={t("anyKind")}
        value={query.kind}
        options={options}
        onChange={(v) => go({ kind: v })}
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
    <nav className="wf-pager" aria-label={t("pagerLabel")}>
      <span>{t("pageInfo", { n: data.items.length, total: data.total })}</span>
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
