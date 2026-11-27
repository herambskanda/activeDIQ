import { type ReactNode, useEffect, useMemo, useState } from "react";

import { api } from "../../api/client";
import { navigate, useLocation } from "../../app/location";
import {
  Banner,
  Button,
  Chip,
  DataGrid,
  type DataGridColumn,
  Progress,
  Skeleton,
  StatePanel,
} from "../../ds/components";
import {
  type ApiClient,
  type Definition,
  type Failure,
  failureOf,
  getDefinition,
  type Row,
  type Run,
} from "./api";
import { Controls } from "./controls";
import { t } from "./messages";
import { ReportsFrame } from "./frame";
import { SubjectPicker } from "./subjects";
import {
  ageFromSeconds,
  cellText,
  failureText,
  filtersTest,
  formatCount,
  formatTime,
  freshnessTone,
  operatorLabel,
  parseView,
  SERVICE_ACCOUNT_COLUMN,
  staleCauseText,
  staleChipDetail,
  staleSources,
  viewToSearch,
  type View,
} from "./model";
import { type RunState, useReportRun, useRows } from "./use-report-run";

type DefinitionState =
  | { readonly status: "loading" }
  | { readonly status: "failed"; readonly failure: Failure }
  | { readonly status: "ready"; readonly definition: Definition };

/** Headers are set in capitals with letter-spacing, plus a sort mark: size the column so a server qualifier such as "(at least)" is never cut off. */
function headerWidthCh(label: string): number {
  return Math.ceil(label.length * 1.3) + 5;
}

function useDefinition(client: ApiClient, id: string) {
  const [state, setState] = useState<DefinitionState>({ status: "loading" });
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    const c = new AbortController();
    setState({ status: "loading" });
    getDefinition(client, id, c.signal).then(
      (definition) => !c.signal.aborted && setState({ status: "ready", definition }),
      (e: unknown) => !c.signal.aborted && setState({ status: "failed", failure: failureOf(e) }),
    );
    return () => c.abort();
  }, [client, id, attempt]);
  return { state, retry: () => setAttempt((n) => n + 1) };
}

/** A report is about specific objects (a group, a user) that the admin chooses before it runs. */
const needsSubjects = (d: Definition) => d.subjectKind !== "" && d.subjectKind !== "none";

/** The kind of object the picker offers; a report that names none (`object`) takes either, so groups lead. */
const subjectKindOf = (d: Definition): "group" | "user" =>
  d.subjectKind === "user" ? "user" : "group";

function FailurePanel({
  failure,
  onRetry,
  retryLabel,
}: {
  readonly failure: Failure;
  readonly onRetry?: () => void;
  readonly retryLabel?: string;
}) {
  const calm = failure.kind === "forbidden" || failure.kind === "not-found";
  const actions =
    onRetry && !calm ? (
      <Button variant="primary" onClick={onRetry}>
        {retryLabel ?? t("retry")}
      </Button>
    ) : undefined;
  return (
    <StatePanel tone={calm ? "neutral" : "error"} title={failure.title} actions={actions}>
      <p>{failure.detail}</p>
      {failure.traceId !== undefined && (
        <p>
          {t("traceId")} <span className="diq-mono">{failure.traceId}</span>
        </p>
      )}
    </StatePanel>
  );
}

function CopyRequest({ text }: { readonly text: string }) {
  const [done, setDone] = useState<"idle" | "copied" | "failed">("idle");
  return (
    <>
      <Button
        onClick={() => {
          navigator.clipboard.writeText(text).then(
            () => setDone("copied"),
            () => setDone("failed"),
          );
        }}
      >
        {t("copyRequestButton")}
      </Button>
      <span role="status" className="diq-hint">
        {done === "copied" && t("copied")}
        {done === "failed" && t("copyFailed")}
      </span>
    </>
  );
}

function RunStrip({ run }: { readonly run: Run }) {
  const tone = freshnessTone(run);
  return (
    <dl className="rp-strip">
      <div>
        <dt>{t("stripData")}</dt>
        <dd>
          <Chip tone={tone}>
            {staleChipDetail(run) !== ""
              ? t("stripStale", { detail: staleChipDetail(run) })
              : run.freshness.label}
          </Chip>
        </dd>
      </div>
      {run.scopeApplied !== null && (
        <div>
          <dt>{t("stripScope")}</dt>
          <dd>{run.scopeApplied}</dd>
        </div>
      )}
      {run.rowCount !== null && (
        <div>
          <dt>{t("stripRows")}</dt>
          <dd className="diq-mono">
            {run.objectsChecked !== null
              ? t("stripRowsChecked", { rows: run.rowCount, checked: run.objectsChecked })
              : formatCount(run.rowCount)}
          </dd>
        </div>
      )}
      {run.asOf !== null && (
        <div>
          <dt>{t("stripAsOf")}</dt>
          <dd className="diq-mono">{formatTime(run.asOf)}</dd>
        </div>
      )}
      <div>
        <dt>{t("stripRun")}</dt>
        <dd className="diq-mono" title={run.id}>
          {run.id.slice(0, 8)}
        </dd>
      </div>
    </dl>
  );
}

function Banners({
  run,
  view,
  definition,
  change,
}: {
  readonly run: Run;
  readonly view: View;
  readonly definition: Definition;
  readonly change: (n: Partial<View>) => void;
}) {
  const out: ReactNode[] = [];
  if (run.freshness.state === "stale") {
    const sources = staleSources(run);
    out.push(
      <Banner key="stale" tone="warn" title={t("bannerStaleTitle")}>
        {sources.length === 0 ? <p>{run.freshness.label}.</p> : null}
        {sources.map((src) => (
          <p key={`${src.connectionId}/${src.namingContextId}`}>
            {t("staleSourceBefore")}
            <strong>{src.connectionName}</strong>
            {t("staleSourceAfter", {
              age: ageFromSeconds(src.ageSeconds),
              at: formatTime(src.lastPassAt),
              cause: staleCauseText(src.cause, run.freshness.thresholdSeconds),
            })}
          </p>
        ))}
        <p>{t("staleExportNote")}</p>
      </Banner>,
    );
  }
  if (run.skippedConnections.length > 0) {
    const n = run.skippedConnections.length;
    out.push(
      <Banner key="skipped" tone="info" title={t("bannerNotSyncedTitle")}>
        <p>{t("notSyncedBody", { count: n })}</p>
      </Banner>,
    );
  }
  if (run.coverage && !run.coverage.complete) {
    const { dcsAnswered: a, dcsInScope: m, unreachable = [] } = run.coverage;
    out.push(
      <Banner key="dc" tone="warn" title={t("dcCoverageTitle", { answered: a, inScope: m })}>
        <p>{t("dcCoverageBody", { missing: m - a, answered: a })}</p>
        {unreachable.length > 0 && (
          <ul aria-label={t("unreachableDcsLabel")}>
            {unreachable.map((u) => (
              <li key={u.dc}>
                <strong>{u.dc}</strong>: {u.error}
              </li>
            ))}
          </ul>
        )}
      </Banner>,
    );
  }
  const preset = definition.presets.find((p) => p.id === (view.preset ?? run.presetId));
  const presetHides = preset !== undefined && filtersTest(preset.filters, SERVICE_ACCOUNT_COLUMN);
  for (const group of run.hiddenGroups) {
    // "Show" only where the report can show the group; the one toggle the console has is the
    // probable-service-account filter.
    const canShow = !group.locked && presetHides;
    out.push(
      <Banner
        key={`hidden-${group.id}`}
        tone="info"
        title={t("hiddenGroupTitle", { count: group.count, label: group.label })}
        actions={
          canShow ? (
            <Button onClick={() => change({ showServiceAccounts: true })}>{t("show")}</Button>
          ) : undefined
        }
      >
        <p>{group.locked ? t("hiddenLockedBody") : t("hiddenBody")}</p>
      </Banner>,
    );
  }
  if (presetHides && view.showServiceAccounts) {
    out.push(
      <Banner
        key="svc"
        tone="info"
        title={t("serviceAccountsIncluded")}
        actions={
          <Button onClick={() => change({ showServiceAccounts: false })}>{t("hideThem")}</Button>
        }
      />,
    );
  }
  return <>{out}</>;
}

function Grid({
  definition,
  run,
  view,
  rows,
  onSort,
}: {
  readonly definition: Definition;
  readonly run: Run;
  readonly view: View;
  readonly rows: ReturnType<typeof useRows>;
  readonly onSort: (key: string) => void;
}) {
  const s = rows.state;
  const columns = useMemo<DataGridColumn<Row>[]>(
    () =>
      s.status !== "ready"
        ? []
        : s.columns.map((c, i) => ({
            key: c.id,
            header: c.label,
            sortable: c.sortable,
            width: Math.max(i === 0 ? 26 : 18, headerWidthCh(c.label)),
            ...(c.type === "integer" ? { align: "end" as const, mono: true } : {}),
            ...(c.type === "time" ? { mono: true } : {}),
            cell: (row: Row) => {
              const cell = row.cells[i];
              return cell ? cellText(cell, c) : "";
            },
          })),
    [s],
  );
  if (s.status === "loading" || s.status === "idle")
    return <Skeleton label={t("loadingRows")} rows={8} />;
  if (s.status === "failed") {
    const f = s.failure;
    if (f.kind === "expired" || f.kind === "scope-changed") return null; // the run panel above says it
    return <FailurePanel failure={f} onRetry={rows.retry} />;
  }
  return (
    <>
      <DataGrid
        caption={t("gridCaption", { name: definition.name, count: run.rowCount ?? s.rows.length })}
        columns={columns}
        rows={s.rows}
        rowKey={(r) => r.rowKey}
        sort={view.sort ? { key: view.sort, dir: view.order } : null}
        onSort={onSort}
        busy={s.busy}
        resizable
        visibleRows={18}
      />
      <p className="rp-pager" role="status">
        {t("pager", { shown: s.rows.length, total: run.rowCount ?? s.rows.length })}
        {s.more && (
          <>
            {" "}
            <Button loading={s.loadingMore} onClick={rows.loadMore}>
              {t("loadMoreRows")}
            </Button>
          </>
        )}
      </p>
    </>
  );
}

function RunBody({
  client,
  definition,
  view,
  change,
  rs,
  rerun,
  cancel,
  retry,
}: {
  readonly client: ApiClient;
  readonly definition: Definition;
  readonly view: View;
  readonly change: (n: Partial<View>) => void;
  readonly rs: RunState;
  readonly rerun: () => void;
  readonly cancel: (id: string) => void;
  readonly retry: (id: string) => void;
}) {
  const run = rs.status === "run" ? rs.run : null;
  const showRows =
    run !== null && run.state === "succeeded" && (run.rowCount ?? 0) > 0 && !run.emptyReason;
  const rows = useRows(
    client,
    showRows ? run.id : null,
    view.sort ? { key: view.sort, order: view.order } : null,
  );

  const onSort = (key: string) => {
    if (view.sort !== key) change({ sort: key, order: "asc" });
    else if (view.order === "asc") change({ order: "desc" });
    else change({ sort: null, order: "asc" });
  };

  if (rs.status === "starting") return <Skeleton label={t("startingReport")} rows={8} />;
  if (rs.status === "failed")
    return <FailurePanel failure={rs.failure} onRetry={rerun} retryLabel={t("retryNewRun")} />;
  const r = rs.run;

  if (r.state === "queued" || r.state === "running") {
    return (
      <div aria-busy="true">
        <p role="status">{t("running", { perDc: String(definition.perDc) })}</p>
        <Progress
          label={t("runProgress", { stage: r.progress.stage.replace(/_/g, " ") })}
          value={r.progress.percent}
        />
        {definition.perDc && <p className="diq-hint">{t("runsInBackground")}</p>}
        <Skeleton label={t("waitingFirstPage")} rows={6} />
        <Button onClick={() => cancel(r.id)}>{t("cancelRun")}</Button>
      </div>
    );
  }
  if (r.state === "failed") {
    const why = r.failure ? failureText(r.failure.reason, r.failure.message) : t("failInternal");
    return (
      <StatePanel
        tone="error"
        title={t("runFailedTitle", { why })}
        actions={
          <Button variant="primary" onClick={() => retry(r.id)}>
            {t("retryNewRun")}
          </Button>
        }
      >
        <p>
          {t("runFailedBefore")}
          <span className="diq-mono">{r.id.slice(0, 8)}</span>
          {t("runFailedAfter")}
        </p>
      </StatePanel>
    );
  }
  if (r.state === "cancelled") {
    return (
      <StatePanel
        title={t("runCancelledTitle")}
        actions={
          <Button variant="primary" onClick={rerun}>
            {t("runAgain")}
          </Button>
        }
      >
        <p>{t("runCancelledBody")}</p>
      </StatePanel>
    );
  }
  if (
    r.state === "expired" ||
    (rows.state.status === "failed" && rows.state.failure.kind === "expired")
  ) {
    return (
      <StatePanel
        title={t("expiredTitle")}
        actions={
          <Button variant="primary" onClick={rerun}>
            {t("runAgainSame")}
          </Button>
        }
      >
        <p>
          {t("expiredBody", {
            started: String(r.startedAt !== null),
            at: r.startedAt !== null ? formatTime(r.startedAt) : "",
          })}
        </p>
      </StatePanel>
    );
  }
  if (rows.state.status === "failed" && rows.state.failure.kind === "scope-changed") {
    return (
      <StatePanel
        title={rows.state.failure.title}
        actions={
          <Button variant="primary" onClick={rerun}>
            {t("runAgain")}
          </Button>
        }
      >
        <p>{rows.state.failure.detail}</p>
      </StatePanel>
    );
  }

  const request = t("scopeRequest", { scope: r.scopeApplied ?? t("scopeNone") });
  let body: ReactNode;
  if (r.emptyReason === "scope_grants_nothing") {
    body = (
      <StatePanel title={t("noScopeTitle")} actions={<CopyRequest text={request} />}>
        <p>{t("noScopeBody")}</p>
      </StatePanel>
    );
  } else if (r.emptyReason) {
    body = (
      <StatePanel title={t("unsupportedScopeTitle")} actions={<CopyRequest text={request} />}>
        <p>{t("unsupportedScopeBody")}</p>
      </StatePanel>
    );
  } else if ((r.rowCount ?? 0) === 0) {
    body = (
      <StatePanel
        title={t("noRowsTitle")}
        actions={
          view.filters.length > 0 ? (
            <Button onClick={() => change({ filters: [] })}>
              {view.filters.length === 1 ? t("removeFilter") : t("removeAllFilters")}
            </Button>
          ) : undefined
        }
      >
        <p>
          {t("noRowsBody", {
            known: String(r.objectsChecked !== null),
            count: r.objectsChecked ?? 0,
            hasAsOf: String(r.asOf !== null),
            at: r.asOf !== null ? formatTime(r.asOf) : "",
          })}
        </p>
      </StatePanel>
    );
  } else {
    body = <Grid definition={definition} run={r} view={view} rows={rows} onSort={onSort} />;
  }
  return (
    <>
      <Banners run={r} view={view} definition={definition} change={change} />
      {body}
    </>
  );
}

/**
 * One report (spec §5, FR-04): opening it runs its preset and shows the first page, with no Generate
 * step. The preset, period, columns, filters and sort are in the address bar; all but the sort make a
 * new run, and the sort re-orders the same run on the server.
 */
export function ReportPage({ client = api }: { readonly client?: ApiClient }) {
  const { pathname, search } = useLocation();
  const id = decodeURIComponent(pathname.split("/")[2] ?? "");
  const searchText = search.toString();
  const view = useMemo(() => parseView(new URLSearchParams(searchText)), [searchText]);
  const { state: def, retry: retryDefinition } = useDefinition(client, id);
  const definition = def.status === "ready" ? def.definition : null;
  const runnable =
    definition !== null && (!needsSubjects(definition) || view.subjects.length > 0)
      ? definition
      : null;
  const { state: rs, rerun, cancel, retry } = useReportRun(client, runnable, view);
  const run = rs.status === "run" ? rs.run : null;

  const change = (next: Partial<View>) =>
    navigate(`/reports/${encodeURIComponent(id)}${viewToSearch({ ...view, ...next })}`);

  let content: ReactNode;
  if (def.status === "loading") content = <Skeleton label={t("loadingReport")} rows={8} />;
  else if (def.status === "failed")
    content = <FailurePanel failure={def.failure} onRetry={retryDefinition} />;
  else {
    const d = def.definition;
    const presetId = view.preset ?? run?.presetId ?? null;
    const alias = d.alsoKnownAs.find(
      (m) => m.presetId === presetId && view.preset !== null,
    )?.meName;
    content = (
      <>
        <h2 className="rp-title">{d.name}</h2>
        {alias !== undefined && <p className="diq-hint">{t("alsoKnownAs", { name: alias })}</p>}
        {run !== null && <RunStrip run={run} />}
        {needsSubjects(d) && (
          <SubjectPicker
            client={client}
            kind={subjectKindOf(d)}
            applied={view.subjects}
            onRun={(subjects) => change({ subjects })}
          />
        )}
        {needsSubjects(d) && view.subjects.length === 0 ? (
          <StatePanel
            title={subjectKindOf(d) === "user" ? t("chooseUserTitle") : t("chooseGroupTitle")}
          >
            <p>{t("chooseBody")}</p>
          </StatePanel>
        ) : (
          <>
            <Controls definition={d} run={run} view={view} change={change} />
            {view.filters.length > 0 && (
              <ul className="rp-applied" aria-label={t("filtersApplied")}>
                {view.filters.map((f, i) => {
                  const col = d.columns.find((c) => c.id === f.column)?.label ?? f.column;
                  const text = t("appliedFilter", {
                    column: col,
                    operator: operatorLabel(f.operator),
                    hasValue: String(f.value !== ""),
                    value: f.value,
                  });
                  return (
                    <li key={`${f.column}${f.operator}${f.value}${i}`}>
                      <Button
                        onClick={() => change({ filters: view.filters.filter((_, j) => j !== i) })}
                      >
                        <span className="diq-sr-only">{t("removeFilterLabel")}</span>
                        {text} ✕
                      </Button>
                    </li>
                  );
                })}
              </ul>
            )}
            <RunBody
              client={client}
              definition={d}
              view={view}
              change={change}
              rs={rs}
              rerun={rerun}
              cancel={(rid) => void cancel(rid)}
              retry={(rid) => void retry(rid)}
            />
          </>
        )}
      </>
    );
  }
  return <ReportsFrame client={client}>{content}</ReportsFrame>;
}
