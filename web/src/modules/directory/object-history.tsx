import { type ReactNode, type Ref, useEffect, useRef, useState } from "react";

import { navigate } from "../../app/location";
import { Button, Select, Skeleton, StatePanel, TextInput } from "../../ds/components";
import { t } from "./messages";
import {
  actorLine,
  CHANGE_KINDS,
  changeHeadline,
  HISTORY_FILTER_DEBOUNCE_MS,
  HISTORY_FILTER_MAX,
  HISTORY_PAGE_SIZE,
  HISTORY_Q_PARAM,
  HISTORY_TYPE_PARAM,
  historyQueryOf,
  historyTypeOf,
  kindLabel,
  memberCountsLine,
  type ObjectChange,
  observedLine,
  RECENT_CHANGES_LIMIT,
  retentionLine,
} from "./object-history-model";
import type { ObjectFailure, ObjectUrlKind } from "./object-model";
import { type HistoryTarget, useObjectHistory } from "./use-object-history";
import type { ApiClient } from "./use-directory-search";

export interface Subject {
  readonly kind: ObjectUrlKind;
  readonly guid: string;
  readonly connection: string | undefined;
}

export function FailurePanel({
  failure,
  onRetry,
}: {
  readonly failure: ObjectFailure;
  readonly onRetry: () => void;
}) {
  return (
    <StatePanel
      tone="error"
      title={failure.title}
      actions={
        failure.kind === "denied" || failure.kind === "unauthenticated" ? undefined : (
          <Button variant="primary" onClick={onRetry}>
            {t("objTryAgain")}
          </Button>
        )
      }
    >
      <p>{failure.detail}</p>
      {failure.traceId !== undefined && (
        <p>
          {t("traceId")} <span className="diq-mono">{failure.traceId}</span>
        </p>
      )}
    </StatePanel>
  );
}

/** One entry of the timeline: what happened, then who and when, then the group member counts if any. */
function Entry({ change: c }: { readonly change: ObjectChange }) {
  const counts = memberCountsLine(c);
  return (
    <li className="hist-entry">
      <p className="hist-entry__what">{changeHeadline(c)}</p>
      <p className="hist-entry__meta">
        {actorLine(c)} <span aria-hidden="true">·</span> {observedLine(c)}
      </p>
      {counts !== undefined && <p className="hist-entry__meta">{counts}</p>}
    </li>
  );
}

function Timeline({
  items,
  label,
  listRef,
}: {
  readonly items: readonly ObjectChange[];
  readonly label: string;
  readonly listRef?: Ref<HTMLOListElement>;
}) {
  return (
    <ol className="hist-list" aria-label={label} ref={listRef} tabIndex={-1}>
      {items.map((c) => (
        <Entry key={c.changeId} change={c} />
      ))}
    </ol>
  );
}

function setHistoryParams(change: (p: URLSearchParams) => void) {
  const params = new URLSearchParams(window.location.search);
  change(params);
  const q = params.toString();
  navigate(window.location.pathname + (q === "" ? "" : `?${q}`), { replace: true });
}

/**
 * The History tab: one timeline of observed changes, newest first, with a filter box and a type facet that are
 * both asked of the server and both kept in the address bar. "Load older changes" pages by the server's cursor.
 */
export function ObjectHistoryTab({
  client,
  subject,
  search,
}: {
  readonly client: ApiClient;
  readonly subject: Subject;
  readonly search: URLSearchParams;
}) {
  const q = historyQueryOf(search.get(HISTORY_Q_PARAM));
  const type = historyTypeOf(search.get(HISTORY_TYPE_PARAM));
  const target: HistoryTarget = {
    kind: subject.kind,
    guid: subject.guid,
    connection: subject.connection,
    q,
    changeKind: type,
    limit: HISTORY_PAGE_SIZE,
  };
  const { state, retry, more } = useObjectHistory(client, target);

  // The box keeps what is typed; the address bar (and so the request) follows after a pause.
  const [typed, setTyped] = useState(q);
  const lastUrlQ = useRef(q);
  useEffect(() => {
    // Back and forward change the address; the box follows it.
    if (lastUrlQ.current !== q) {
      lastUrlQ.current = q;
      setTyped(q);
    }
  }, [q]);
  useEffect(() => {
    if (typed === lastUrlQ.current) return;
    const timer = setTimeout(() => {
      lastUrlQ.current = typed;
      setHistoryParams((p) => {
        if (typed === "") p.delete(HISTORY_Q_PARAM);
        else p.set(HISTORY_Q_PARAM, typed);
      });
    }, HISTORY_FILTER_DEBOUNCE_MS);
    return () => clearTimeout(timer);
  }, [typed]);

  const filtered = q !== "" || type !== undefined;
  const filterBox = useRef<HTMLInputElement>(null);
  const clearFilters = () => {
    // The Clear button goes with the filters: the focus moves to the filter box, not to the page.
    filterBox.current?.focus();
    lastUrlQ.current = "";
    setTyped("");
    setHistoryParams((p) => {
      p.delete(HISTORY_Q_PARAM);
      p.delete(HISTORY_TYPE_PARAM);
    });
  };

  // When the last page lands the "Load older changes" button goes; the focus moves to the timeline.
  const timeline = useRef<HTMLOListElement>(null);
  const askedOlder = useRef(false);
  const ended = state.status === "done" && state.nextCursor === null;
  useEffect(() => {
    if (ended && askedOlder.current) {
      askedOlder.current = false;
      timeline.current?.focus();
    }
  }, [ended]);
  const loadOlder = () => {
    askedOlder.current = true;
    more();
  };

  let body: ReactNode;
  if (state.status === "loading") {
    body = <Skeleton label={t("histLoading")} rows={3} />;
  } else if (state.status === "failed") {
    body = <FailurePanel failure={state.failure} onRetry={retry} />;
  } else if (state.items.length === 0) {
    body = filtered ? (
      <StatePanel
        title={t("histNoMatch")}
        actions={<Button onClick={clearFilters}>{t("histClearFilters")}</Button>}
      >
        <p>{t("histNoMatchDetail")}</p>
      </StatePanel>
    ) : (
      <StatePanel title={t("histEmpty")}>
        <p>{retentionLine(state.page)}</p>
      </StatePanel>
    );
  } else {
    body = (
      <>
        <Timeline items={state.items} label={t("histTimeline")} listRef={timeline} />
        {state.moreFailure !== undefined && (
          <p className="hist-error" role="alert">
            {state.moreFailure.title} {state.moreFailure.detail}
            {state.moreFailure.traceId !== undefined && (
              <>
                {" "}
                {t("traceId")} <span className="diq-mono">{state.moreFailure.traceId}</span>
              </>
            )}
          </p>
        )}
        {state.nextCursor !== null && (
          <Button onClick={loadOlder} loading={state.loadingMore}>
            {state.loadingMore ? t("histLoadingMore") : t("histLoadOlder")}
          </Button>
        )}
        <p className="obj-note">{retentionLine(state.page)}</p>
      </>
    );
  }

  return (
    <section aria-label={t("objTabHistory")} aria-busy={state.status === "loading"}>
      <div className="hist-filters">
        <TextInput
          inputRef={filterBox}
          label={t("histFilterLabel")}
          type="search"
          value={typed}
          maxLength={HISTORY_FILTER_MAX}
          placeholder={t("histFilterPlaceholder")}
          onChange={(e) => setTyped(e.target.value)}
        />
        <Select
          label={t("histTypeLabel")}
          value={type ?? ""}
          options={[
            { value: "", label: t("histTypeAll") },
            ...CHANGE_KINDS.map((k) => ({ value: k, label: kindLabel(k) })),
          ]}
          onChange={(v) =>
            setHistoryParams((p) => {
              if (v === "") p.delete(HISTORY_TYPE_PARAM);
              else p.set(HISTORY_TYPE_PARAM, v);
            })
          }
        />
        {filtered && <Button onClick={clearFilters}>{t("histClearFilters")}</Button>}
      </div>
      <div role="status" className="diq-sr-only">
        {state.status === "done" && filtered
          ? t("histCountAnnounce", { count: state.items.length })
          : ""}
      </div>
      {body}
    </section>
  );
}

/**
 * Recent changes on the Overview: the newest few history rows, from the same read as the History tab.
 * "View all history" opens the tab. Nothing is rendered while empty or failed beyond a plain line, so the
 * Overview never claims a count the API did not give.
 */
export function RecentChanges({
  client,
  subject,
  onViewAll,
}: {
  readonly client: ApiClient;
  readonly subject: Subject;
  readonly onViewAll: () => void;
}) {
  const { state, retry } = useObjectHistory(client, {
    kind: subject.kind,
    guid: subject.guid,
    connection: subject.connection,
    q: "",
    changeKind: undefined,
    limit: RECENT_CHANGES_LIMIT,
  });
  let body: ReactNode;
  if (state.status === "loading") body = <Skeleton label={t("histLoading")} rows={2} />;
  else if (state.status === "failed")
    body = <FailurePanel failure={state.failure} onRetry={retry} />;
  else if (state.items.length === 0) body = <p>{t("histEmpty")}</p>;
  else {
    body = (
      <>
        <Timeline items={state.items} label={t("histRecentLabel")} />
        {state.nextCursor !== null && <Button onClick={onViewAll}>{t("histViewAll")}</Button>}
      </>
    );
  }
  return (
    <section className="obj-card" aria-label={t("histRecent")}>
      <h2 className="obj-card__title">{t("histRecent")}</h2>
      {body}
    </section>
  );
}
