import { type FormEvent, useEffect, useId, useMemo, useRef, useState } from "react";

import { objectName } from "../../app/object-name";
import { api } from "../../api/client";
import { formatDateTime } from "../../app/i18n";
import { navigate, useLocation } from "../../app/location";
import {
  Button,
  Card,
  Chip,
  type Column,
  Highlight,
  Link,
  PageHeader,
  SegmentedControl,
  Skeleton,
  StatePanel,
  Table,
  TextInput,
} from "../../ds/components";
import "./search-results.css";
import { t } from "./messages";
import {
  disambiguatorOf,
  chipView,
  hitHref,
  identifiersOf,
  PAGE_SIZE,
  searchHref,
  rangesOf,
  type SearchGroup,
  type SearchHit,
  type SearchResult,
  types,
  typeOf,
  validateSearchText,
} from "./search-results-model";
import { type ApiClient, useDirectorySearch } from "./use-directory-search";

/** How long typing must pause before the search is sent. */
export const DEBOUNCE_MS = 300;

const ALL = "all";
const singular = (type: string): string =>
  ({
    users: t("singularUser"),
    groups: t("singularGroup"),
    computers: t("singularComputer"),
    contacts: t("singularContact"),
  })[type] ?? type;
const PLURAL = (type: string) =>
  types()
    .find((x) => x.value === type)
    ?.label.toLowerCase() ?? type;

/**
 * The full results page ("Show all", IA 5.7): every permitted hit of one search, filterable by
 * type, paged by the server. The text and the type live in the address bar so a search can be
 * bookmarked and stepped through with back and forward. Every value shown is a field of the API's
 * answer; the page has no data of its own.
 */
export function SearchResultsPage({ client = api }: { readonly client?: ApiClient }) {
  const { search } = useLocation();
  const urlQ = search.get("q") ?? "";
  const type = typeOf(search.get("type"));
  // A refused text that arrives in the address bar is never sent and is taken out of the URL.
  const urlRefusal = validateSearchText(urlQ.trim());
  const committed = urlRefusal === undefined ? urlQ.trim() : "";

  const [text, setText] = useState(urlRefusal === undefined ? urlQ : "");
  const [notice, setNotice] = useState<string | undefined>(urlRefusal);
  const input = useRef<HTMLInputElement>(null);
  const resultsId = useId();

  // Back and forward change the address; the box follows it.
  useEffect(() => {
    if (urlRefusal !== undefined) {
      setNotice(urlRefusal);
      setText("");
      const kept = typeOf(new URLSearchParams(window.location.search).get("type"));
      navigate(searchHref("", kept), { replace: true });
    } else {
      setText((typed) => (typed.trim() === urlQ ? typed : urlQ));
    }
  }, [urlQ, urlRefusal]);

  const trimmed = text.trim();
  const invalid = validateSearchText(trimmed) ?? notice;

  // Debounce: move to the typed text once typing pauses. Refused text is never put in the address.
  useEffect(() => {
    if (validateSearchText(trimmed) !== undefined || trimmed === committed) return;
    const timer = setTimeout(() => navigate(searchHref(trimmed, type)), DEBOUNCE_MS);
    return () => clearTimeout(timer);
  }, [trimmed, committed, type]);

  const { state, retry, page, next, previous, first, counts } = useDirectorySearch(
    client,
    committed,
    type,
  );

  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (validateSearchText(trimmed) === undefined) navigate(searchHref(trimmed, type));
  };
  const clear = () => {
    setText("");
    setNotice(undefined);
    navigate(searchHref("", type));
    input.current?.focus();
  };

  const options = [
    { value: ALL, label: t("filterAll") },
    ...types().map((x) => {
      const n = counts[x.value];
      return {
        value: x.value,
        label: n === undefined ? x.label : t("filterWithCount", { label: x.label, count: n }),
      };
    }),
  ];

  return (
    <main className="diq-page">
      <PageHeader title={t("searchPageTitle")} />
      <form role="search" onSubmit={submit}>
        <TextInput
          label={t("searchDirectoryLabel")}
          inputRef={input}
          type="search"
          autoComplete="off"
          spellCheck={false}
          placeholder={t("searchDirectoryPlaceholder")}
          value={text}
          error={invalid}
          onChange={(e) => {
            setNotice(undefined);
            setText(e.target.value);
          }}
          trailing={text !== "" && <Button onClick={clear}>{t("clear")}</Button>}
        />
      </form>

      <div className="sr-filter">
        <SegmentedControl
          label={t("filterType")}
          name="type"
          options={options}
          value={type ?? ALL}
          onChange={(v) => {
            if (v === null) return;
            navigate(searchHref(committed, typeOf(v)));
          }}
        />
      </div>

      <section aria-labelledby={`${resultsId}-results`} aria-busy={state.status === "loading"}>
        <h2 id={`${resultsId}-results`} className="diq-sr-only">
          {t("resultsHeading")}
        </h2>
        {state.status === "idle" && <StatePanel>{t("idleAll")}</StatePanel>}
        {state.status === "loading" && <Skeleton label={t("searching")} rows={8} />}
        {state.status === "failed" && (
          <StatePanel tone="error" title={state.failure.title}>
            <p>{state.failure.detail}</p>
            {state.failure.traceId !== undefined && (
              <p>
                {t("traceId")} <span className="diq-mono">{state.failure.traceId}</span>
              </p>
            )}
            {state.failure.kind === "unauthenticated" && (
              <Button
                variant="primary"
                onClick={() => {
                  const here = window.location.pathname + window.location.search;
                  window.location.assign(`/sign-in?next=${encodeURIComponent(here)}`);
                }}
              >
                {t("signIn")}
              </Button>
            )}
            {(state.failure.kind === "rate-limited" ||
              state.failure.kind === "unreachable" ||
              state.failure.kind === "error") && (
              <Button variant="primary" onClick={retry}>
                {t("retry")}
              </Button>
            )}
            {state.failure.kind === "invalid" && first !== undefined && (
              <Button variant="primary" onClick={first}>
                {t("backToFirst")}
              </Button>
            )}
            {state.failure.kind === "invalid" && first === undefined && (
              <Button onClick={clear}>{t("clearSearch")}</Button>
            )}
          </StatePanel>
        )}
        {state.status === "done" && (
          <Answer
            result={state.result}
            q={committed}
            type={type}
            page={page}
            next={next}
            previous={previous}
            clear={clear}
          />
        )}
      </section>
    </main>
  );
}

function Answer({
  result,
  q,
  type,
  page,
  next,
  previous,
  clear,
}: {
  readonly result: SearchResult;
  readonly q: string;
  readonly type: ReturnType<typeof typeOf>;
  readonly page: number;
  readonly next: (() => void) | undefined;
  readonly previous: (() => void) | undefined;
  readonly clear: () => void;
}) {
  const hits = result.groups.flatMap((g) => g.items);
  const showDomain = hits.some((h) => h.domain !== "");
  const columns = useMemo(() => columnsOf(showDomain, hits), [showDomain, hits]);

  if (hits.length === 0) {
    return result.refine ? (
      <StatePanel title={t("keepTyping")}>
        <p>{t("tooManyObjects")}</p>
        <Button onClick={clear}>{t("clearSearch")}</Button>
      </StatePanel>
    ) : (
      <StatePanel title={t("noObjectsTitle", { query: shorten(q) })}>
        <p>{t("noObjectsHint")}</p>
        <Button onClick={clear}>{t("clearSearch")}</Button>
      </StatePanel>
    );
  }

  const chosen = type === undefined ? undefined : result.groups.find((g) => g.type === type);
  const moreGroups = type === undefined ? result.groups.filter((g) => g.more === true) : [];
  return (
    <>
      <p className="diq-hint" role="status">
        {summaryOf(hits.length, chosen, page, type)}
      </p>
      {result.refine && (
        <StatePanel title={t("keepTyping")}>
          <p>{t("tooManyObjectsCounts")}</p>
        </StatePanel>
      )}
      <Card flush>
        <Table
          caption={t("tableSearchResults")}
          columns={columns}
          rows={hits}
          rowKey={(h) => `${h.type}:${h.objectId}`}
        />
      </Card>
      {moreGroups.length > 0 && (
        <ul className="sr-more">
          {moreGroups.map((g) => (
            <li key={g.type}>
              <Link to={searchHref(q, typeOf(g.type))}>
                {g.count === undefined
                  ? t("showAll", { noun: PLURAL(g.type) })
                  : t("showAllCount", { count: g.count, noun: PLURAL(g.type) })}
              </Link>
            </li>
          ))}
        </ul>
      )}
      {chosen?.limitReached === true && <p className="diq-hint">{t("limitReached")}</p>}
      {(previous !== undefined || next !== undefined) && (
        <nav className="sr-pages" aria-label={t("resultPages")}>
          {previous !== undefined && <Button onClick={previous}>{t("previousPage")}</Button>}
          <span>{t("pageN", { page })}</span>
          {next !== undefined && (
            <Button variant="primary" onClick={next}>
              {t("nextPage")}
            </Button>
          )}
        </nav>
      )}
      <p className="sr-foot">
        {result.asOf === null ? (
          t("notSynced")
        ) : (
          <>{t("inventoryAsOf", { when: formatDateTime(result.asOf) })}</>
        )}
      </p>
    </>
  );
}

function shorten(q: string): string {
  const chars = Array.from(q);
  return chars.length <= 60 ? q : `${chars.slice(0, 59).join("")}…`;
}

function summaryOf(
  shown: number,
  group: SearchGroup | undefined,
  page: number,
  type: ReturnType<typeof typeOf>,
): string {
  if (group === undefined || type === undefined) {
    return t("resultsShown", { count: shown });
  }
  const from = (page - 1) * PAGE_SIZE + 1;
  const to = from + shown - 1;
  return group.count === undefined
    ? t("showingRange", { first: from, last: to, noun: PLURAL(type) })
    : t("showingRangeOf", { first: from, last: to, count: group.count, noun: PLURAL(type) });
}

function Marked({
  text,
  field,
  hit,
}: {
  readonly text: string;
  readonly field: SearchHit["highlights"][number]["field"];
  readonly hit: SearchHit;
}) {
  return <Highlight text={text} ranges={rangesOf(field, hit.highlights)} />;
}

function columnsOf(showDomain: boolean, rows: readonly SearchHit[]): readonly Column<SearchHit>[] {
  const hasStatus = rows.some((r) => r.status.some((c) => chipView(c) !== undefined));
  const hasDisambiguator = rows.some((r) => disambiguatorOf(r) !== "");
  const cols: Column<SearchHit>[] = [
    { key: "type", header: t("colType"), cell: (h) => singular(h.type) },
    {
      key: "name",
      header: t("colName"),
      rowHeader: true,
      cell: (h) => {
        const name = (
          <Marked
            text={objectName(h)}
            field={h.displayName ? "displayName" : "samAccountName"}
            hit={h}
          />
        );
        const href = hitHref(h);
        return href === undefined ? name : <Link to={href}>{name}</Link>;
      },
      title: (h) => objectName(h),
    },
    {
      key: "identifiers",
      header: t("colIdentifiers"),
      mono: true,
      cell: (h) => (
        <>
          {identifiersOf(h).map((id, i) => (
            <span key={id}>
              {i > 0 && " · "}
              <Marked text={id} field={fieldOf(h, id)} hit={h} />
            </span>
          ))}
        </>
      ),
      title: (h) => identifiersOf(h).join(" · "),
    },
    {
      key: "status",
      header: t("colStatus"),
      cell: (h) => (
        <span className="sr-chips">
          {h.status.flatMap((c, i) => {
            const v = chipView(c);
            return v === undefined
              ? []
              : [
                  <Chip key={`${c.kind}:${i}`} tone={v.tone}>
                    {v.label}
                  </Chip>,
                ];
          })}
        </span>
      ),
    },
    {
      key: "disambiguator",
      header: t("colTitleOffice"),
      cell: (h) => disambiguatorOf(h),
      title: disambiguatorOf,
    },
    {
      key: "dn",
      header: t("colDn"),
      mono: true,
      cell: (h) => h.distinguishedName,
      title: (h) => h.distinguishedName,
    },
  ];
  const shown = cols.filter(
    (c) => (c.key !== "status" || hasStatus) && (c.key !== "disambiguator" || hasDisambiguator),
  );
  if (showDomain) {
    shown.push({
      key: "domain",
      header: t("colDomain"),
      mono: true,
      cell: (h) => h.domain,
      title: (h) => h.domain,
    });
  }
  return shown;
}

/** Which highlight field an identifier of a hit is, so its matched stretch can be marked. */
function fieldOf(
  hit: SearchHit,
  identifier: string,
): "samAccountName" | "userPrincipalName" | "mail" {
  if (hit.samAccountName === identifier) return "samAccountName";
  if (hit.userPrincipalName === identifier) return "userPrincipalName";
  return "mail";
}
