import { useCallback, useEffect, useState, type FormEvent } from "react";

import "./audit.css";
import { api } from "../../api/client";
import { formatDateTime } from "../../app/i18n";
import { navigate, useLocation } from "../../app/location";
import {
  Button,
  Card,
  Chip,
  Link,
  PageHeader,
  Skeleton,
  StatePanel,
  Table,
  TextInput,
} from "../../ds/components";
import {
  type ApiClient,
  type AuditEvent,
  type Failure,
  type Filters,
  failureOf,
  listEvents,
  NO_FILTERS,
} from "./api";
import { t } from "./messages";
import {
  draftErrors,
  filtersOf,
  isFiltered,
  outcomeChip,
  searchOf,
  targetHref,
  viaText,
} from "./model";

type State =
  | { readonly status: "loading" }
  | { readonly status: "failed"; readonly failure: Failure }
  | {
      readonly status: "ready";
      readonly items: readonly AuditEvent[];
      readonly cursor: string | null;
      readonly more: "idle" | "loading" | "failed";
      readonly moreFailure?: Failure;
    };

const sameKey = (f: Filters) => JSON.stringify(f);

/** Audit > activeDIQ activity: the tenant's audit events, oldest first, with the filters the API supports. */
export function ActivityPage({ client = api }: { readonly client?: ApiClient }) {
  const { search } = useLocation();
  const filters = filtersOf(search);
  const key = sameKey(filters);
  const [state, setState] = useState<State>({ status: "loading" });
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    const c = new AbortController();
    setState({ status: "loading" });
    listEvents(client, JSON.parse(key) as Filters, null, c.signal).then(
      (page) =>
        !c.signal.aborted &&
        setState({ status: "ready", items: page.items, cursor: page.nextCursor, more: "idle" }),
      (e: unknown) => !c.signal.aborted && setState({ status: "failed", failure: failureOf(e) }),
    );
    return () => c.abort();
  }, [client, key, attempt]);

  const loadMore = useCallback(() => {
    if (state.status !== "ready" || state.cursor === null) return;
    const { items, cursor } = state;
    setState({ ...state, more: "loading" });
    listEvents(client, filters, cursor).then(
      (page) =>
        setState({
          status: "ready",
          items: [...items, ...page.items],
          cursor: page.nextCursor,
          more: "idle",
        }),
      (e: unknown) =>
        setState({ status: "ready", items, cursor, more: "failed", moreFailure: failureOf(e) }),
    );
  }, [client, state, key]);

  const apply = (f: Filters) => navigate(`/audit/activity${searchOf(f)}`);

  let body;
  if (state.status === "loading") {
    body = <Skeleton rows={8} label={t("loading")} />;
  } else if (state.status === "failed") {
    const f = state.failure;
    body =
      f.kind === "forbidden" ? (
        <StatePanel title={f.title}>
          <p>{f.detail}</p>
        </StatePanel>
      ) : (
        <StatePanel
          tone="error"
          title={f.title}
          actions={
            <Button variant="primary" onClick={() => setAttempt((n) => n + 1)}>
              {t("retry")}
            </Button>
          }
        >
          <p>{f.detail}</p>
          {f.traceId !== undefined && (
            <p>
              {t("traceId")} <span className="diq-mono">{f.traceId}</span>
            </p>
          )}
        </StatePanel>
      );
  } else if (state.items.length === 0 && state.cursor === null) {
    body = isFiltered(filters) ? (
      <StatePanel
        title={t("noMatchTitle")}
        actions={<Button onClick={() => apply(NO_FILTERS)}>{t("clear")}</Button>}
      >
        <p>{t("noMatchBody")}</p>
      </StatePanel>
    ) : (
      <StatePanel title={t("emptyTitle")}>
        <p>{t("emptyBody")}</p>
      </StatePanel>
    );
  } else {
    body = <Results state={state} onMore={loadMore} />;
  }

  const denied = state.status === "failed" && state.failure.kind === "forbidden";

  return (
    <div className="diq-page au-page">
      <PageHeader
        title={t("title")}
        subtitle={t("sub")}
        breadcrumb={{
          label: t("breadcrumb"),
          items: [{ label: t("crumbAudit") }, { label: t("title") }],
        }}
      />
      {!denied && <FilterForm key={key} filters={filters} onApply={apply} />}
      {body}
    </div>
  );
}

function FilterForm({
  filters,
  onApply,
}: {
  readonly filters: Filters;
  readonly onApply: (f: Filters) => void;
}) {
  const [draft, setDraft] = useState<Filters>(filters);
  const [tried, setTried] = useState(false);
  const errors = tried ? draftErrors(draft) : {};
  const set = (k: keyof Filters) => (e: { target: { value: string } }) =>
    setDraft({ ...draft, [k]: e.target.value });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    setTried(true);
    if (Object.keys(draftErrors(draft)).length > 0) return;
    onApply({
      dc: draft.dc.trim(),
      credentialId: draft.credentialId.trim(),
      target: draft.target.trim().toLowerCase(),
      from: draft.from,
      to: draft.to,
    });
  };
  return (
    <form className="au-filters" role="search" aria-label={t("filtersLabel")} onSubmit={submit}>
      <TextInput label={t("fDc")} value={draft.dc} onChange={set("dc")} maxLength={253} />
      <TextInput
        label={t("fCredential")}
        value={draft.credentialId}
        onChange={set("credentialId")}
        maxLength={128}
      />
      <TextInput
        label={t("fTarget")}
        value={draft.target}
        onChange={set("target")}
        error={errors.target}
        spellCheck={false}
      />
      <TextInput label={t("fFrom")} type="date" value={draft.from} onChange={set("from")} />
      <TextInput
        label={t("fTo")}
        type="date"
        value={draft.to}
        onChange={set("to")}
        error={errors.to}
      />
      <div className="au-filters__actions">
        <Button variant="primary" type="submit">
          {t("apply")}
        </Button>
        {isFiltered(filters) && <Button onClick={() => onApply(NO_FILTERS)}>{t("clear")}</Button>}
      </div>
    </form>
  );
}

function Results({
  state,
  onMore,
}: {
  readonly state: Extract<State, { status: "ready" }>;
  readonly onMore: () => void;
}) {
  const { items, cursor, more } = state;
  return (
    <Card flush>
      {items.length > 0 && (
        <Table
          caption={t("captionTable")}
          rows={items}
          rowKey={(e) => e.eventId}
          columns={[
            { key: "seq", header: t("colSeq"), mono: true, cell: (e) => e.seq },
            {
              key: "when",
              header: t("colWhen"),
              mono: true,
              cell: (e) => formatDateTime(e.at),
              title: (e) => e.at,
            },
            {
              key: "event",
              header: t("colEvent"),
              cell: (e) => (
                <div className="diq-cell2">
                  <span className="diq-mono">{e.kind}</span>
                  <span className="diq-cell2__sub">
                    {[e.component, e.operation].filter(Boolean).join(" / ")}
                  </span>
                </div>
              ),
              title: (e) => e.kind,
            },
            {
              key: "requester",
              header: t("colRequester"),
              cell: (e) => (
                <div className="diq-cell2">
                  <span>{e.requester.id}</span>
                  <span className="diq-cell2__sub">
                    {[e.requester.kind, viaText(e)].filter(Boolean).join(", ")}
                  </span>
                </div>
              ),
              title: (e) => e.requester.id,
            },
            {
              key: "target",
              header: t("colTarget"),
              mono: true,
              cell: (e) => {
                if (e.target === undefined) return t("noTarget");
                const href = targetHref(e);
                return href === undefined ? e.target : <Link to={href}>{e.target}</Link>;
              },
              title: (e) => e.target ?? "",
            },
            { key: "dc", header: t("colDc"), mono: true, cell: (e) => e.dc ?? t("noDc") },
            {
              key: "outcome",
              header: t("colOutcome"),
              cell: (e) => {
                const c = outcomeChip(e.outcome);
                return <Chip tone={c.tone}>{c.text}</Chip>;
              },
            },
          ]}
        />
      )}
      <div className="au-foot">
        <p role="status" className="au-foot__text">
          {more === "loading"
            ? t("loadingMore")
            : [t("shown", { n: items.length }), cursor === null ? t("endOfTrail") : undefined]
                .filter(Boolean)
                .join(". ")}
        </p>
        {more === "failed" && state.moreFailure && (
          <p role="alert" className="au-foot__text">
            {state.moreFailure.title}. {state.moreFailure.detail}
          </p>
        )}
        {cursor !== null && (
          <>
            {items.length === 0 && <p className="au-foot__text">{t("moreOnServer")}</p>}
            <Button loading={more === "loading"} onClick={onMore}>
              {t("loadMore")}
            </Button>
          </>
        )}
      </div>
    </Card>
  );
}
