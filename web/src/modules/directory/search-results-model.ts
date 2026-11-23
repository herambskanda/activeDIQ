// The /search page's logic with no React in it: what a query may be, how the API's chips and
// highlights are worded and split, where a row may link, and how a failure is explained. Every
// value shown comes from the API's DirectorySearchResult; nothing here invents a status or a count.
import { ApiError } from "../../api/client";
import type { components } from "../../api/schema.gen";
import type { ChipTone } from "../../ds/components";
import { currentLocale } from "../../app/i18n";
import { t } from "./messages";
import { type Failure, validateQuery } from "./search-model";

type Schemas = components["schemas"];
export type SearchHit = Schemas["DirectorySearchHit"];
export type SearchGroup = Schemas["DirectorySearchGroup"];
export type SearchResult = Schemas["DirectorySearchResult"];
export type SearchChip = Schemas["DirectorySearchChip"];
export type SearchType = Schemas["DirectorySearchType"];

export const USERS_PATH = "/directory/users";
export const SEARCH_PATH = "/search";

/** The API's longest accepted q (DirectorySearchRequest). */
export const MAX_SEARCH_LENGTH = 256;

/** Hits per page when one type is chosen, and per type when all are shown (the API's maximum). */
export const PAGE_SIZE = 50;

/** The kinds of object, in the API's group order. */
export const types = (): readonly { readonly value: SearchType; readonly label: string }[] => [
  { value: "users", label: t("typeUsers") },
  { value: "groups", label: t("typeGroups") },
  { value: "computers", label: t("typeComputers") },
  { value: "contacts", label: t("typeContacts") },
];

/** The `type` from the address bar, or undefined (all kinds) when it is absent or not one we know. */
export function typeOf(raw: string | null): SearchType | undefined {
  return types().find((x) => x.value === raw)?.value;
}

export const recoveryPasswordMessage = (): string => t("recoveryPassword");

/**
 * A BitLocker recovery password is 48 digits, usually typed as eight groups of six joined by
 * dashes (IA 5.2). It is a secret, so the console refuses it before any request and never keeps it
 * in the address bar. The rule follows ADR-0011 rule 7: decide on the NFKC form (full-width digits
 * become ASCII), take out whitespace and every dash (`Pd`), and refuse when a run of 48 or more
 * decimal digits (`Nd`, so other scripts' digits count too) is left. The browser is stricter than
 * the server in one way: it also takes out the separators `. _ , : ; /`, because refusing a
 * secret early costs nothing and a miss puts it in the address bar and history.
 */
export function looksLikeRecoveryPassword(q: string): boolean {
  const folded = q.normalize("NFKC").replace(/[\s\p{Z}\p{Pd}._,:;/]/gu, "");
  return /\p{Nd}{48,}/u.test(folded);
}

/** The server answered successfully but not with a search result this page can read. */
export class MalformedAnswerError extends Error {
  readonly traceId: string | undefined;

  constructor(traceId: string | undefined) {
    super("search answer could not be read"); // developer text, never shown
    this.name = "MalformedAnswerError";
    this.traceId = traceId;
  }
}

function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/**
 * Checks that an answer has the shape the page reads (groups of hits, the refine flag, asOf) and
 * returns it typed, or throws MalformedAnswerError. A 200 with no body, a 204 or a body of another
 * shape must reach the error state with Retry, never a blank console.
 */
export function readSearchResult(data: unknown, traceId?: string): SearchResult {
  const ok =
    isObject(data) &&
    typeof data["refine"] === "boolean" &&
    Array.isArray(data["groups"]) &&
    data["groups"].every(
      (g: unknown) =>
        isObject(g) &&
        typeof g["type"] === "string" &&
        Array.isArray(g["items"]) &&
        g["items"].every(
          (h: unknown) =>
            isObject(h) &&
            typeof h["objectId"] === "string" &&
            typeof h["type"] === "string" &&
            typeof h["displayName"] === "string" &&
            typeof h["distinguishedName"] === "string" &&
            typeof h["domain"] === "string" &&
            Array.isArray(h["highlights"]) &&
            Array.isArray(h["status"]),
        ),
    );
  if (!ok) throw new MalformedAnswerError(traceId);
  return data as SearchResult;
}

/**
 * Why `q` would not be sent, or undefined when it can be. The search takes typed text: syntax
 * characters have no meaning, so only the API's own limits (length, NUL) are checked, plus the
 * recovery-password refusal. An empty q is not an error; it is no search.
 */
export function validateSearchText(q: string): string | undefined {
  if (looksLikeRecoveryPassword(q)) return recoveryPasswordMessage();
  if (Array.from(q).length > MAX_SEARCH_LENGTH) {
    return t("queryTooLong", { max: MAX_SEARCH_LENGTH });
  }
  if (q.includes("\u0000")) return t("queryNul");
  return undefined;
}

/** The address of the page for a query and optional type; the query is never added when empty. */
export function searchHref(q: string, type?: SearchType): string {
  const params = new URLSearchParams();
  if (q !== "") params.set("q", q);
  if (type !== undefined) params.set("type", type);
  const s = params.toString();
  return s === "" ? SEARCH_PATH : `${SEARCH_PATH}?${s}`;
}

// ---- Status chips ------------------------------------------------------------------------------

export interface ChipView {
  readonly tone: ChipTone;
  readonly label: string;
}

// The source locale words day-month ("31 Mar", IA 5.3), so en formats as en-GB; other locales use their own.
const intlLocale = (): string => {
  const l = currentLocale();
  return l === "en" ? "en-GB" : l;
};

function timeOf(at: string, timeZone?: string): string | undefined {
  const d = new Date(at);
  if (Number.isNaN(d.getTime())) return undefined;
  return new Intl.DateTimeFormat(intlLocale(), {
    hour: "2-digit",
    minute: "2-digit",
    hourCycle: "h23",
    ...(timeZone ? { timeZone } : {}),
  }).format(d);
}

function dayOf(at: string, withTime: boolean, timeZone?: string): string | undefined {
  const d = new Date(at);
  if (Number.isNaN(d.getTime())) return undefined;
  const day = new Intl.DateTimeFormat(intlLocale(), {
    day: "numeric",
    month: "short",
    ...(timeZone ? { timeZone } : {}),
  }).format(d);
  return withTime ? `${day} ${timeOf(at, timeZone) ?? ""}`.trim() : day;
}

/**
 * Words one chip as the IA does (5.3): "Locked 09:12", "Disabled", "Password expired",
 * "Password expires in 3 d", "Expires 31 Mar", "Deleted 1 Oct 16:42", "TIER 0", "Cloud only".
 * The time is shown in the viewer's time zone unless `timeZone` says otherwise. A kind this console
 * does not know (the enum is open) returns undefined and is not shown.
 */
const lockedAt = (when: string | undefined): string =>
  when === undefined ? t("chipLocked") : t("chipLockedAt", { when });
const expiresOn = (when: string | undefined): string =>
  when === undefined ? t("chipExpires") : t("chipExpiresOn", { when });
const deletedAt = (when: string | undefined): string =>
  when === undefined ? t("chipDeleted") : t("chipDeletedAt", { when });

export function chipView(chip: SearchChip, timeZone?: string): ChipView | undefined {
  switch (chip.kind) {
    case "locked":
      return {
        tone: "crit",
        label: lockedAt(chip.at === undefined ? undefined : timeOf(chip.at, timeZone)),
      };
    case "disabled":
      return { tone: "muted", label: t("chipDisabled") };
    case "passwordExpired":
      return { tone: "crit", label: t("chipPasswordExpired") };
    case "passwordExpiresInDays":
      return chip.days === undefined
        ? undefined
        : { tone: "warn", label: t("chipPasswordExpiresIn", { days: chip.days }) };
    case "accountExpires":
      return {
        tone: "warn",
        label: expiresOn(chip.at === undefined ? undefined : dayOf(chip.at, false, timeZone)),
      };
    case "deleted":
      return {
        tone: "muted",
        label: deletedAt(chip.at === undefined ? undefined : dayOf(chip.at, true, timeZone)),
      };
    case "tier0":
      return { tone: "warn", label: t("chipTier0") };
    case "cloudOnly":
      return { tone: "muted", label: t("chipCloudOnly") };
    default:
      return undefined;
  }
}

// ---- Row text ----------------------------------------------------------------------------------

/** The identifiers a row shows in mono: account name, then user principal name, then mail. */
export function identifiersOf(hit: SearchHit): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const v of [hit.samAccountName, hit.userPrincipalName, hit.mail]) {
    if (v === undefined || v === "" || seen.has(v.toLowerCase())) continue;
    seen.add(v.toLowerCase());
    out.push(v);
  }
  return out;
}

/** Title, then office, then department: whatever the inventory holds that tells two people apart. */
export function disambiguatorOf(hit: SearchHit): string {
  const d = hit.disambiguator;
  if (d === undefined) return "";
  return [d.title, d.office, d.department].filter((v) => v !== undefined && v !== "").join(" · ");
}

export interface Segment {
  readonly text: string;
  readonly match: boolean;
}

/**
 * Splits `text` by the API's highlight ranges for `field`. Ranges count Unicode code points from
 * the start of the value, so the text is split by code point, not by UTF-16 unit. Ranges that
 * overlap or run past the end are clipped; a range with no length is ignored.
 */
export function segmentsOf(
  text: string,
  field: SearchHit["highlights"][number]["field"],
  highlights: readonly SearchHit["highlights"][number][],
): Segment[] {
  const chars = Array.from(text);
  const marked = new Array<boolean>(chars.length).fill(false);
  for (const h of highlights) {
    if (h.field !== field) continue;
    const end = Math.min(chars.length, h.start + h.length);
    for (let i = Math.max(0, h.start); i < end; i++) marked[i] = true;
  }
  const out: Segment[] = [];
  chars.forEach((c, i) => {
    const last = out[out.length - 1];
    const match = marked[i] === true;
    if (last && last.match === match) out[out.length - 1] = { text: last.text + c, match };
    else out.push({ text: c, match });
  });
  return out;
}

// ---- Where a row may link ----------------------------------------------------------------------

/**
 * Where each kind of object opens. Only a kind with a page that exists is listed: at checkpoint 2a
 * that is users, which open the user search filtered to the identifier. Groups, computers and
 * contacts show no link until a page for them is registered. A test holds every path here to a
 * route the directory module registers.
 */
export const OBJECT_DESTINATIONS: Partial<Record<SearchType, string>> = { users: USERS_PATH };

/** The link of a row, or undefined when its kind has no page or no identifier the page can search. */
export function hitHref(hit: SearchHit): string | undefined {
  const path = (OBJECT_DESTINATIONS as Readonly<Record<string, string | undefined>>)[hit.type];
  if (path === undefined) return undefined;
  // The user search refuses some characters, so a link to it must name an identifier it accepts.
  const identifier = [hit.samAccountName, hit.userPrincipalName, hit.mail].find(
    (v) => v !== undefined && v !== "" && validateQuery(v) === undefined,
  );
  if (identifier === undefined) return undefined;
  return `${path}?${new URLSearchParams({ q: identifier }).toString()}`;
}

// ---- Failures ----------------------------------------------------------------------------------

function codeOf(error: ApiError): string | undefined {
  return error.problem.errors?.find((e) => e.code !== "")?.code ?? error.problem.code;
}

/**
 * Maps a failed search to what the page says. Never repeats the search text and never shows a
 * stack trace or an unknown payload; the trace ID is carried so an admin can quote it.
 */
export function searchFailureOf(error: unknown): Failure {
  if (error instanceof MalformedAnswerError) {
    return {
      kind: "error",
      title: t("malformedTitle"),
      detail: t("malformedDetail"),
      ...(error.traceId === undefined ? {} : { traceId: error.traceId }),
    };
  }
  if (error instanceof ApiError) {
    const traceId = typeof error.problem.traceId === "string" ? error.problem.traceId : undefined;
    const withId = traceId === undefined ? {} : { traceId };
    switch (error.status) {
      case 400: {
        const code = codeOf(error);
        if (code === "query_refused") {
          return {
            kind: "invalid",
            title: t("refusedTitle"),
            detail: recoveryPasswordMessage(),
            ...withId,
          };
        }
        if (code === "cursor_invalid" || code === "cursor_requires_type") {
          return {
            kind: "invalid",
            title: t("cursorGoneTitle"),
            detail: t("cursorGoneDetail"),
            ...withId,
          };
        }
        return {
          kind: "invalid",
          title: t("badTextTitle"),
          detail: error.problem.detail ?? error.problem.title,
          ...withId,
        };
      }
      case 401:
        return {
          kind: "unauthenticated",
          title: t("unauthTitle"),
          detail: t("unauthDetail"),
          ...withId,
        };
      case 403:
        return {
          kind: "denied",
          title: t("deniedAllTitle"),
          detail: t("deniedAllDetail"),
          ...withId,
        };
      case 429:
        return {
          kind: "rate-limited",
          title: t("rateTitle"),
          detail: t("rateDetail"),
          ...withId,
        };
      case 503:
        return {
          kind: "error",
          title: t("unavailableTitle"),
          detail: t("unavailableDetail"),
          ...withId,
        };
      default:
        return {
          kind: "error",
          title: t("errorTitle"),
          detail: t("errorDetail"),
          ...withId,
        };
    }
  }
  return {
    kind: "unreachable",
    title: t("unreachableTitle"),
    detail: t("unreachableDetail"),
  };
}
