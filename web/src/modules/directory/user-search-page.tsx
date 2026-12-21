import { type FormEvent, useEffect, useId, useMemo, useRef } from "react";

import { api } from "../../api/client";
import { formatDateTime } from "../../app/i18n";
import { objectName } from "../../app/object-name";
import {
  Button,
  Card,
  Chip,
  type Column,
  Link,
  PageHeader,
  Skeleton,
  StatePanel,
  Table,
  TextInput,
} from "../../ds/components";
import "./search-results.css";
import { t } from "./messages";
import {
  chipView,
  disambiguatorOf,
  hitHref,
  identifiersOf,
  PAGE_SIZE,
  type SearchHit,
  type SearchResult,
  validateSearchText,
} from "./search-results-model";
import { type ApiClient, useDirectorySearch } from "./use-directory-search";
import { useQueryInUrl } from "./use-query-in-url";

/** How long typing must pause before the search is sent. */
export const DEBOUNCE_MS = 300;

/**
 * The user search (/directory/users?q=). It asks directory.search for users only, so it answers
 * from the inventory, trimmed by the caller's ReadScope, and pages by the API's cursor. Every
 * value shown is a field of the API's answer.
 */
export function UserSearchPage({ client = api }: { readonly client?: ApiClient }) {
  const { text, setText, committed, commit } = useQueryInUrl();
  const resultsId = useId();
  const input = useRef<HTMLInputElement>(null);

  const trimmed = text.trim();
  const invalid = validateSearchText(trimmed);
  // A refused text that arrives in the address bar is never sent.
  const toSend = validateSearchText(committed) === undefined ? committed : "";

  // Debounce: send the search once typing pauses. Refused text is never sent.
  useEffect(() => {
    if (invalid !== undefined || trimmed === committed) return;
    const timer = setTimeout(() => commit(trimmed), DEBOUNCE_MS);
    return () => clearTimeout(timer);
  }, [trimmed, invalid, committed, commit]);

  const { state, retry, page, next, previous, first } = useDirectorySearch(client, toSend, "users");

  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (invalid === undefined) commit(trimmed);
  };
  const clear = () => {
    setText("");
    commit("");
    input.current?.focus();
  };

  return (
    <main className="diq-page">
      <PageHeader
        title={t("pageTitle")}
        breadcrumb={{
          label: t("objBreadcrumb"),
          items: [{ label: t("objDirectory") }, { label: t("objKindUsers") }],
        }}
      />
      <form role="search" className="sr-filterbar" onSubmit={submit}>
        <TextInput
          label={t("searchLabel")}
          inputRef={input}
          type="search"
          autoComplete="off"
          spellCheck={false}
          placeholder={t("searchPlaceholderUsers")}
          value={text}
          error={invalid ?? validateSearchText(committed)}
          onChange={(e) => setText(e.target.value)}
          trailing={text !== "" && <Button onClick={clear}>{t("clear")}</Button>}
        />
      </form>

      <section aria-labelledby={`${resultsId}-results`} aria-busy={state.status === "loading"}>
        <h2 id={`${resultsId}-results`} className="diq-sr-only">
          {t("resultsHeading")}
        </h2>
        {state.status === "idle" && <StatePanel>{t("idleUsers")}</StatePanel>}
        {state.status === "loading" && <Skeleton label={t("searching")} />}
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
            q={toSend}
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
  page,
  next,
  previous,
  clear,
}: {
  readonly result: SearchResult;
  readonly q: string;
  readonly page: number;
  readonly next: (() => void) | undefined;
  readonly previous: (() => void) | undefined;
  readonly clear: () => void;
}) {
  const group = result.groups.find((g) => g.type === "users");
  const users = group?.items ?? [];
  const showDomain = users.some((u) => u.domain !== "");
  const columns = useMemo(() => columnsOf(showDomain, users), [showDomain, users]);

  if (users.length === 0) {
    return result.refine ? (
      <StatePanel title={t("keepTyping")}>
        <p>{t("tooManyUsers")}</p>
        <Button onClick={clear}>{t("clearSearch")}</Button>
      </StatePanel>
    ) : (
      <StatePanel title={t("noUsersTitle", { query: shorten(q) })}>
        <p>{t("noUsersHint")}</p>
        <Button onClick={clear}>{t("clearSearch")}</Button>
      </StatePanel>
    );
  }

  const from = (page - 1) * PAGE_SIZE + 1;
  const to = from + users.length - 1;
  return (
    <>
      <p className="sr-count" role="status">
        {page === 1 && next === undefined
          ? t("usersFound", { count: users.length })
          : group?.count === undefined
            ? t("showingRange", { first: from, last: to, noun: t("nounUsers") })
            : t("showingRangeOf", {
                first: from,
                last: to,
                count: group.count,
                noun: t("nounUsers"),
              })}
      </p>
      {result.refine && (
        <StatePanel title={t("keepTyping")}>
          <p>{t("tooManyUsersCounts")}</p>
        </StatePanel>
      )}
      <Card flush>
        <Table
          caption={t("tableMatchingUsers")}
          columns={columns}
          rows={users}
          rowKey={(u) => u.objectId}
        />
      </Card>
      {group?.limitReached === true && <p className="diq-hint">{t("limitReached")}</p>}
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

function columnsOf(showDomain: boolean, rows: readonly SearchHit[]): readonly Column<SearchHit>[] {
  const hasStatus = rows.some((r) => r.status.some((c) => chipView(c) !== undefined));
  const hasDisambiguator = rows.some((r) => disambiguatorOf(r) !== "");
  const cols: Column<SearchHit>[] = [
    {
      key: "name",
      header: t("colDisplayNameShort"),
      rowHeader: true,
      cell: (u) => {
        const href = hitHref(u);
        return href === undefined ? objectName(u) : <Link to={href}>{objectName(u)}</Link>;
      },
      title: (u) => objectName(u),
    },
    {
      key: "identifiers",
      header: t("colIdentifiersUsers"),
      mono: true,
      cell: (u) => identifiersOf(u).join(" · "),
      title: (u) => identifiersOf(u).join(" · "),
    },
    {
      key: "status",
      header: t("colStatus"),
      cell: (u) => (
        <span className="sr-chips">
          {u.status.flatMap((c, i) => {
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
      cell: (u) => disambiguatorOf(u),
      title: disambiguatorOf,
    },
    {
      key: "dn",
      header: t("colDn"),
      mono: true,
      cell: (u) => u.distinguishedName,
      title: (u) => u.distinguishedName,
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
      cell: (u) => u.domain,
      title: (u) => u.domain,
    });
  }
  return shown;
}
