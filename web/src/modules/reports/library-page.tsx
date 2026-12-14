import { useEffect, useState } from "react";

import { api } from "../../api/client";
import { navigate, useLocation } from "../../app/location";
import { Button, Card, Link, Select, Skeleton, StatePanel, TextInput } from "../../ds/components";
import type { ApiClient, DefinitionSummary } from "./api";
import { ReportsFrame } from "./frame";
import { t } from "./messages";
import { categories, categoryLabel } from "./model";
import { useDefinitions } from "./use-definitions";

/** How long typing must pause before the library filter is sent. */
export const FILTER_DEBOUNCE_MS = 300;

const hrefOf = (d: DefinitionSummary) => `/reports/${encodeURIComponent(d.id)}`;

function setParams(update: Record<string, string>) {
  const p = new URLSearchParams(window.location.search);
  for (const [k, v] of Object.entries(update)) {
    if (v === "") p.delete(k);
    else p.set(k, v);
  }
  const s = p.toString();
  navigate(`${window.location.pathname}${s === "" ? "" : `?${s}`}`);
}

/**
 * The library (spec §5): reports grouped by category, filtered on the server by name, description
 * and ManageEngine name. It is for browsing; the fast path is `/` search. The filter and category
 * are in the address bar.
 */
export function LibraryPage({ client = api }: { readonly client?: ApiClient }) {
  const { search } = useLocation();
  const q = search.get("q") ?? "";
  const category = search.get("category") ?? "";
  const [text, setText] = useState(q);

  // Back and forward change the address, so the box follows it.
  useEffect(() => setText(q), [q]);
  useEffect(() => {
    const t = text.trim();
    if (t === q) return;
    const timer = setTimeout(() => setParams({ q: t }), FILTER_DEBOUNCE_MS);
    return () => clearTimeout(timer);
  }, [text, q]);

  const { state, retry, loadMore } = useDefinitions(client, { q, category });
  const filtered = q !== "" || category !== "";
  // A role without reports.run has nothing to filter: the controls would change the address and
  // nothing else, so they are not rendered.
  const forbidden = state.status === "failed" && state.failure.kind === "forbidden";

  let body;
  if (state.status === "loading") {
    body = <Skeleton label={t("loadingReports")} />;
  } else if (state.status === "failed") {
    body =
      state.failure.kind === "forbidden" ? (
        <StatePanel title={state.failure.title}>
          <p>{state.failure.detail}</p>
        </StatePanel>
      ) : (
        <StatePanel tone="error" title={state.failure.title}>
          <p>{state.failure.detail}</p>
          {state.failure.traceId !== undefined && (
            <p>
              {t("traceId")} <span className="diq-mono">{state.failure.traceId}</span>
            </p>
          )}
          <Button variant="primary" onClick={retry}>
            {t("retry")}
          </Button>
        </StatePanel>
      );
  } else if (state.items.length === 0) {
    body = filtered ? (
      <StatePanel
        title={q !== "" ? t("noReportMatches", { query: q }) : t("noReportInCategory")}
        actions={
          <Button
            onClick={() => {
              setText("");
              setParams({ q: "", category: "" });
            }}
          >
            {t("clearFilter")}
          </Button>
        }
      >
        <p>{t("noMatchHint")}</p>
      </StatePanel>
    ) : (
      <StatePanel title={t("libraryEmptyTitle")}>
        <p>{t("libraryEmptyHint")}</p>
      </StatePanel>
    );
  } else {
    const groups = new Map<string, DefinitionSummary[]>();
    for (const d of state.items) groups.set(d.category, [...(groups.get(d.category) ?? []), d]);
    const known = categories();
    const order = [
      ...known.map((c) => c.id),
      ...[...groups.keys()].filter((k) => !known.some((c) => c.id === k)),
    ];
    body = (
      <>
        {order
          .filter((id) => groups.has(id))
          .map((id) => {
            const reports = groups.get(id) ?? [];
            return (
              <Card
                key={id}
                title={categoryLabel(id)}
                // While more pages wait, a count of what has arrived would be wrong.
                {...(state.more ? {} : { subtitle: t("reportCount", { count: reports.length }) })}
              >
                <ul className="rp-lib__list">
                  {reports.map((d) => (
                    <li key={d.id} className="rp-lib__row">
                      <div className="rp-lib__name">
                        <Link to={hrefOf(d)}>{d.name}</Link>
                        <span className="rp-lib__desc" title={d.description}>
                          {d.description}
                        </span>
                      </div>
                      {d.alsoKnownAs.length > 0 && (
                        <span
                          className="rp-lib__aka"
                          title={d.alsoKnownAs.map((m) => m.meName).join(", ")}
                        >
                          {t("alsoKnownAsList", {
                            names: d.alsoKnownAs
                              .slice(0, 2)
                              .map((m) => m.meName)
                              .join(", "),
                            more: Math.max(0, d.alsoKnownAs.length - 2),
                          })}
                        </span>
                      )}
                      <Link to={hrefOf(d)} className="diq-btn rp-lib__run">
                        {t("libraryRun")}
                        <span className="diq-sr-only"> {d.name}</span>
                      </Link>
                    </li>
                  ))}
                </ul>
              </Card>
            );
          })}
        {state.more && (
          <Button loading={state.loadingMore} onClick={loadMore}>
            {t("loadMoreReports")}
          </Button>
        )}
      </>
    );
  }

  return (
    <ReportsFrame
      client={client}
      subtitle={t("librarySub")}
      tab={forbidden ? undefined : "library"}
    >
      {!forbidden && (
        <form role="search" className="rp-lib__filter" onSubmit={(e) => e.preventDefault()}>
          <TextInput
            label={t("filterReports")}
            type="search"
            autoComplete="off"
            spellCheck={false}
            placeholder={t("filterPlaceholder")}
            value={text}
            onChange={(e) => setText(e.target.value)}
          />
          <Select
            label={t("category")}
            placeholder={t("allCategories")}
            options={categories().map((c) => ({ value: c.id, label: c.label }))}
            value={category}
            onChange={(v) => setParams({ category: v })}
          />
        </form>
      )}
      <section
        className="rp-lib"
        aria-busy={state.status === "loading"}
        aria-label={t("reportsSection")}
      >
        {body}
      </section>
    </ReportsFrame>
  );
}
