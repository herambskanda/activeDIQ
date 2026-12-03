// The reports screens' logic with no React in it: search hits, the address-bar state of a report,
// the run request built from it, filter typing and cell text. Tested in model.test.ts.
import type {
  Cell,
  ColumnInfo,
  Definition,
  DefinitionSummary,
  DetailInteger,
  DetailText,
  DetailTime,
  Filter,
  FilterView,
  Preset,
  Run,
  RunParameters,
  Value,
} from "./api";
import { formatDateTime, formatNumber } from "../../app/i18n";
import { t } from "./messages";

// ---- categories --------------------------------------------------------------------------

/** The library categories of the contract (ReportCategory), in the order the library lists them. */
export const CATEGORY_IDS: readonly string[] = [
  "users",
  "passwords",
  "groups",
  "computers",
  "contacts",
  "organizational_units",
];

const CATEGORY_LABEL = {
  users: () => t("categoryUsers"),
  passwords: () => t("categoryPasswords"),
  groups: () => t("categoryGroups"),
  computers: () => t("categoryComputers"),
  contacts: () => t("categoryContacts"),
  organizational_units: () => t("categoryOrganizationalUnits"),
} as const satisfies Record<string, () => string>;

/** The categories with their labels in the current locale. */
export const categories = (): readonly { readonly id: string; readonly label: string }[] =>
  CATEGORY_IDS.map((id) => ({ id, label: categoryLabel(id) }));

/** A category's label; a value this console does not know is shown readably rather than hidden. */
export function categoryLabel(id: string): string {
  const known = (CATEGORY_LABEL as Record<string, (() => string) | undefined>)[id];
  if (known) return known();
  const text = id.replace(/_/g, " ");
  return text.charAt(0).toUpperCase() + text.slice(1);
}

// ---- search hits -------------------------------------------------------------------------

export interface Hit {
  readonly key: string;
  readonly definitionId: string;
  /** The preset the hit opens; absent means the report's default. */
  readonly presetId?: string;
  readonly label: string;
  readonly sub: string;
  /** The ManageEngine name that matched, shown as "Also known as" on the report. */
  readonly alias: string | null;
}

export const HIT_LIMIT = 8;

const terms = (q: string) => q.toLowerCase().split(/\s+/).filter(Boolean);
const hasAll = (hay: string, ts: readonly string[]) =>
  ts.every((t) => hay.toLowerCase().includes(t));

/**
 * The hits for a query over the library entries the server returned for it: a hit per matching
 * ManageEngine name (it opens that name's preset), then the report itself. Every term must appear.
 */
export function searchHits(
  entries: readonly DefinitionSummary[],
  query: string,
): { hits: Hit[]; total: number } {
  const ts = terms(query);
  if (ts.length === 0) return { hits: [], total: 0 };
  const all: Hit[] = [];
  for (const d of entries) {
    const sub = t("hitSub", { category: categoryLabel(d.category), name: d.name });
    let aliased = false;
    for (const me of d.alsoKnownAs) {
      if (!hasAll(me.meName, ts)) continue;
      aliased = true;
      all.push({
        key: `${d.id}:${me.presetId}`,
        definitionId: d.id,
        presetId: me.presetId,
        label: me.meName,
        sub,
        alias: me.meName,
      });
    }
    if (
      hasAll(`${d.name} ${categoryLabel(d.category)}`, ts) ||
      (!aliased && hasAll(d.description, ts))
    ) {
      all.push({
        key: d.id,
        definitionId: d.id,
        label: d.name,
        sub: categoryLabel(d.category),
        alias: null,
      });
    }
  }
  const startsFirst = (h: Hit) => (h.label.toLowerCase().startsWith(ts[0] ?? "") ? 0 : 1);
  const sorted = all
    .map((h, i) => ({ h, i }))
    .sort((a, b) => startsFirst(a.h) - startsFirst(b.h) || a.i - b.i)
    .map((x) => x.h);
  return { hits: sorted.slice(0, HIT_LIMIT), total: sorted.length };
}

/** Where a hit opens: the report, with its preset when the hit names one. */
export function hitHref(hit: Pick<Hit, "definitionId" | "presetId">): string {
  const q = hit.presetId ? `?preset=${encodeURIComponent(hit.presetId)}` : "";
  return `/reports/${encodeURIComponent(hit.definitionId)}${q}`;
}

type CompareOp = Extract<Filter, { kind: "compare" }>["operator"];

// ---- filters -----------------------------------------------------------------------------

/** A filter the admin added to the report, in the address bar as `f=<column>:<operator>:<value>`. */
export interface UserFilter {
  readonly column: string;
  readonly operator: string;
  readonly value: string;
}

const OPERATOR_LABEL = {
  equals: () => t("opEquals"),
  not_equals: () => t("opNotEquals"),
  contains: () => t("opContains"),
  starts_with: () => t("opStartsWith"),
  less_than: () => t("opLessThan"),
  less_or_equal: () => t("opLessOrEqual"),
  greater_than: () => t("opGreaterThan"),
  greater_or_equal: () => t("opGreaterOrEqual"),
  has_value: () => t("opHasValue"),
  empty: () => t("opEmpty"),
  within_last: () => t("opWithinLast"),
  within_next: () => t("opWithinNext"),
  older_than: () => t("opOlderThan"),
} as const satisfies Record<string, () => string>;

/** The words for a filter operator; an operator this console does not know is shown as sent. */
export function operatorLabel(operator: string): string {
  return (OPERATOR_LABEL as Record<string, (() => string) | undefined>)[operator]?.() ?? operator;
}

const OPERATORS_BY_TYPE: Readonly<Record<string, readonly string[]>> = {
  text: ["equals", "not_equals", "contains", "starts_with", "has_value", "empty"],
  integer: [
    "equals",
    "not_equals",
    "less_than",
    "less_or_equal",
    "greater_than",
    "greater_or_equal",
    "has_value",
    "empty",
  ],
  boolean: ["equals"],
  enum: ["equals", "not_equals", "has_value", "empty"],
  time: ["has_value", "empty", "within_last", "within_next", "older_than"],
};

const NO_VALUE = new Set(["has_value", "empty"]);
const DAYS = new Set(["within_last", "within_next", "older_than"]);

/** The operators the console offers for a column: the API's list for it, narrowed to those this console can type a value for. */
export function operatorsFor(column: ColumnInfo): string[] {
  const ok = OPERATORS_BY_TYPE[column.type] ?? [];
  return column.filterable ? column.filterOperators.filter((o) => ok.includes(o)) : [];
}

export const needsValue = (operator: string) => !NO_VALUE.has(operator);

/** Why a filter's value is not acceptable, or undefined. The API checks again. */
export function filterProblem(
  column: ColumnInfo,
  operator: string,
  value: string,
): string | undefined {
  if (!needsValue(operator)) return undefined;
  const v = value.trim();
  if (v === "") return t("enterValue");
  if (DAYS.has(operator) || column.type === "integer") {
    if (!/^-?\d{1,15}$/.test(v)) return t("enterWholeNumber");
    if (DAYS.has(operator) && Number(v) < 0) return t("enterDays");
  }
  if (column.type === "text" && v.length > 256) return t("textTooLong", { max: 256 });
  return undefined;
}

function typedValue(column: ColumnInfo, value: string): Value {
  switch (column.type) {
    case "integer":
      return { kind: "integer", value: Number(value) };
    case "boolean":
      return { kind: "boolean", value: value === "true" };
    case "enum":
      return { kind: "enum", value };
    default:
      return { kind: "text", value };
  }
}

/** A user filter as the run request carries it. */
export function toFilter(f: UserFilter, columns: readonly ColumnInfo[]): Filter | undefined {
  const column = columns.find((c) => c.id === f.column);
  if (!column) return undefined;
  const id = f.column as Extract<Filter, { kind: "presence" }>["column"];
  const v = f.value.trim();
  if (f.operator === "has_value" || f.operator === "empty") {
    return { kind: "presence", column: id, presence: f.operator };
  }
  if (DAYS.has(f.operator)) {
    return {
      kind: "relative_time",
      column: id,
      relation: f.operator as "within_last" | "within_next" | "older_than",
      days: Number(v),
    };
  }
  return {
    kind: "compare",
    column: id,
    operator: f.operator as Extract<Filter, { kind: "compare" }>["operator"],
    value: typedValue(column, v),
  };
}

/** A stored filter (a preset's, or a run's) as a request filter, so a preset's filters can be kept when others are added. */
export function viewToFilter(v: FilterView): Filter | undefined {
  if (v.kind === "group") {
    const filters = v.filters.map(viewToFilter).filter((f): f is Filter => f !== undefined);
    const m = v.match as string;
    const match: "all" | "any" | "none" = m === "any" || m === "none" ? m : "all";
    return { kind: "group", match, filters };
  }
  const column = v.column as Extract<Filter, { kind: "presence" }>["column"];
  const first = v.values[0];
  const op = v.operator as string; // an open enum: the cases below are the ones this console can send
  switch (op) {
    case "has_value":
    case "empty":
      return { kind: "presence", column, presence: op };
    case "within_last":
    case "within_next":
    case "older_than":
      return first?.kind === "integer"
        ? { kind: "relative_time", column, relation: op, days: first.value }
        : undefined;
    case "in":
      return { kind: "in", column, values: v.values };
    case "equals":
    case "not_equals":
    case "less_than":
    case "less_or_equal":
    case "greater_than":
    case "greater_or_equal":
    case "contains":
    case "starts_with":
      return first
        ? { kind: "compare", column, operator: op as CompareOp, value: first }
        : undefined;
    default:
      return undefined;
  }
}

export const SERVICE_ACCOUNT_COLUMN = "probable_service_account";

/** True when a stored filter tree tests `column` anywhere. */
export function filtersTest(filters: readonly FilterView[], column: string): boolean {
  return filters.some((f) =>
    f.kind === "group" ? filtersTest(f.filters, column) : f.column === column,
  );
}

/** The stored filters without any test of `column` (empty groups disappear). */
export function withoutColumn(filters: readonly FilterView[], column: string): FilterView[] {
  const out: FilterView[] = [];
  for (const f of filters) {
    if (f.kind === "group") {
      const inner = withoutColumn(f.filters, column);
      if (inner.length > 0) out.push({ ...f, filters: inner });
    } else if (f.column !== column) out.push(f);
  }
  return out;
}

// ---- the address-bar state of one report -------------------------------------------------

export type SortOrder = "asc" | "desc";

/** Everything about a report view that is in the address bar. A change of any of it except the sort is a new run. */
export interface View {
  readonly preset: string | null;
  readonly days: number | null;
  readonly columns: readonly string[] | null;
  readonly filters: readonly UserFilter[];
  /** Probable service accounts are shown although the preset hides them. */
  readonly showServiceAccounts: boolean;
  readonly sort: string | null;
  readonly order: SortOrder;
  /** The objectGUIDs of the groups or users a subject report is about (GRP-02, GRP-03). */
  readonly subjects: readonly string[];
  /** The row whose detail pane is open (`?row=<rowKey>`); not part of the run. */
  readonly row: string | null;
}

export const EMPTY_VIEW: View = {
  preset: null,
  days: null,
  columns: null,
  filters: [],
  showServiceAccounts: false,
  sort: null,
  order: "asc",
  subjects: [],
  row: null,
};

export const PERIOD_DAYS: readonly number[] = [7, 30, 90, 180, 365];

/** The most subjects one run takes (the API accepts 1..100). */
export const MAX_SUBJECTS = 100;
const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * The API asks for the connection beside each GUID but resolves a subject by its objectGUID alone, and
 * the directory search does not return a connection. Until it does, this placeholder fills the field.
 */
const NO_CONNECTION = "00000000-0000-0000-0000-000000000000";

export function parseView(search: URLSearchParams): View {
  const days = Number(search.get("days"));
  const cols = search.get("cols");
  const filters: UserFilter[] = [];
  for (const raw of search.getAll("f")) {
    const a = raw.indexOf(":");
    const b = raw.indexOf(":", a + 1);
    if (a <= 0 || b <= a) continue;
    filters.push({
      column: raw.slice(0, a),
      operator: raw.slice(a + 1, b),
      value: raw.slice(b + 1),
    });
  }
  const sort = search.get("sort");
  return {
    preset: search.get("preset") || null,
    days: PERIOD_DAYS.includes(days) ? days : null,
    columns: cols ? cols.split(",").filter(Boolean) : null,
    filters,
    showServiceAccounts: search.get("svc") === "1",
    sort: sort || null,
    order: search.get("order") === "desc" ? "desc" : "asc",
    subjects: [...new Set(search.getAll("s").filter((g) => GUID.test(g)))].slice(0, MAX_SUBJECTS),
    row: search.get("row") || null,
  };
}

export function viewToSearch(v: View): string {
  const p = new URLSearchParams();
  if (v.preset) p.set("preset", v.preset);
  if (v.days !== null) p.set("days", String(v.days));
  if (v.columns) p.set("cols", v.columns.join(","));
  for (const f of v.filters) p.append("f", `${f.column}:${f.operator}:${f.value}`);
  for (const g of v.subjects) p.append("s", g);
  if (v.showServiceAccounts) p.set("svc", "1");
  if (v.row) p.set("row", v.row);
  if (v.sort) {
    p.set("sort", v.sort);
    if (v.order === "desc") p.set("order", "desc");
  }
  const s = p.toString();
  return s === "" ? "" : `?${s}`;
}

/** The part of the view that defines a run: the sort is not part of it (sorting re-orders the same run). */
export function runKey(v: View): string {
  return viewToSearch({ ...v, sort: null, order: "asc", row: null });
}

/**
 * The request for a run of this view. Fields the view does not change are left out, so the preset's
 * (and then the definition's) values apply. Filters in a request replace the preset's, so when the admin
 * adds a filter or shows service accounts, the preset's own filters are sent along with theirs.
 */
export function buildRunBody(
  definition: Pick<Definition, "id" | "columns">,
  preset: Preset | undefined,
  view: View,
  timeZone: string | null = viewerTimeZone(),
) {
  const parameters: RunParameters = {};
  if (view.days !== null) parameters.period = { kind: "last_days", days: view.days };
  if (view.subjects.length > 0) {
    parameters.subjects = view.subjects.map((guid) => ({ connectionId: NO_CONNECTION, guid }));
  }
  if (view.columns) parameters.columns = view.columns as NonNullable<RunParameters["columns"]>;
  if (view.filters.length > 0 || view.showServiceAccounts) {
    const base = preset?.filters ?? [];
    const kept = view.showServiceAccounts ? withoutColumn(base, SERVICE_ACCOUNT_COLUMN) : base;
    const filters = kept.map(viewToFilter).filter((f): f is Filter => f !== undefined);
    for (const f of view.filters) {
      const typed = toFilter(f, definition.columns);
      if (typed) filters.push(typed);
    }
    parameters.filters = filters;
  }
  return {
    definitionId: definition.id,
    ...(view.preset ? { presetId: view.preset } : {}),
    ...(Object.keys(parameters).length > 0 ? { parameters } : {}),
    ...(timeZone ? { timeZone } : {}),
  };
}

// ---- change-history row detail -------------------------------------------------------------

/** The reports whose rows have a detail pane (USR-06, GRP-05, CMP-03, CTC-02, OU-02) share this dataset. */
export const CHANGE_HISTORY_DATASET = "inventory.object_changes";

export const isChangeHistory = (d: Pick<Definition, "dataset">) =>
  d.dataset === CHANGE_HISTORY_DATASET;

/**
 * The one switch for the change-history row detail pane. Off because GetReportRunRowDetail answers
 * 501 until T-2551 ships, so every opened row would show "The request failed". When T-2551 is
 * merged, set this to true: the pane, its link, keyboard stepping and `?row=` all come back.
 */
export const ROW_DETAIL_ENABLED = false;

/** Whether this report's rows open the detail pane: the right dataset, and the switch on. */
export const hasRowDetail = (d: Pick<Definition, "dataset">) =>
  ROW_DETAIL_ENABLED && isChangeHistory(d);

/** A time the history holds, or the words for one it does not (FR-09: never blank, never a guess). */
export function detailTimeText(d: DetailTime): string {
  return d.kind === "time" ? formatTime(d.value) : t("detailNotRecorded");
}

export function detailTextValue(d: DetailText, absent = t("detailAbsent")): string {
  if (d.kind === "text") return d.value;
  return d.kind === "absent" ? absent : t("detailNotRead");
}

export function detailIntegerText(n: DetailInteger): string {
  return n.kind === "integer" ? n.value : t("detailNotRecorded");
}

/** The chip beside the changed-at time: where that time comes from. */
export function basisText(basis: string): string {
  switch (basis) {
    case "origin":
      return t("basisOrigin");
    case "observed":
      return t("basisObserved");
    case "last_seen":
      return t("basisLastSeen");
    default:
      return basis.replace(/_/g, " ");
  }
}

/** The gap line: minutes between the previous observation and this change, with the rule it comes from. */
export function gapText(minutes: DetailInteger): string {
  if (minutes.kind !== "integer") return t("gapNone");
  return t("gapMinutes", { minutes: Number(minutes.value) });
}

/** Why a removed object's restore status is not known (never inferred from elapsed time, spec rule 7). */
export function restoreReasonText(reason: string): string {
  if (reason === "deleted_objects_not_readable") return t("restoreDeletedObjects");
  return reason.replace(/_/g, " ");
}

/** The viewer's IANA zone (such as Europe/Berlin) from the browser, so PDF and HTML exports show their local time. */
export function viewerTimeZone(): string | null {
  try {
    const zone = Intl.DateTimeFormat().resolvedOptions().timeZone;
    return zone && zone.length <= 64 ? zone : null;
  } catch {
    return null;
  }
}

// ---- header facts ------------------------------------------------------------------------

export type FreshnessTone = "ok" | "warn" | "muted";

export function freshnessTone(run: Pick<Run, "freshness" | "coverage">): FreshnessTone {
  if (run.freshness.state === "stale") return "warn";
  if (run.freshness.state === "not_synced_yet") return "muted";
  if (run.freshness.state === "per_dc_read" && run.coverage && !run.coverage.complete)
    return "warn";
  return "ok";
}

const MINUTE = 60_000;

/** "3 h 5 min": a span of whole minutes, without "ago". */
function spanText(minutes: number): string {
  if (minutes < 60) return t("spanMinutes", { n: minutes });
  const h = Math.floor(minutes / 60);
  const m = minutes % 60;
  if (h < 48) return m === 0 ? t("spanHours", { h }) : t("spanHoursMinutes", { h, m });
  return t("spanDays", { days: Math.floor(h / 24) });
}

/** "3 h 5 min ago": the age of the data, for the stale banner. */
export function ageText(from: Date, now: Date): string {
  const minutes = Math.max(0, Math.round((now.getTime() - from.getTime()) / MINUTE));
  if (minutes < 1) return t("agoLessThanMinute");
  return t("ago", { span: spanText(minutes) });
}

/** "3 h 5 min ago" from an age in seconds, as the API states it (no clock of ours involved). */
export function ageFromSeconds(seconds: number): string {
  return ageText(new Date(0), new Date(Math.max(0, seconds) * 1000));
}

/** The same age without "ago" ("3 h 5 min"), for a limit rather than an age. */
function spanFromSeconds(seconds: number): string {
  const minutes = Math.max(0, Math.round(seconds / 60));
  return minutes < 1 ? t("spanMinutes", { n: 0 }) : spanText(minutes);
}

type StaleSource = Run["freshness"]["stale"][number];

/** Why a naming context is stale, in words (ReportStaleCause). An unknown cause is shown as sent. */
export function staleCauseText(cause: string, thresholdSeconds: number | null): string {
  switch (cause) {
    case "older_than_threshold":
      return thresholdSeconds === null
        ? t("staleOlderThanLimit")
        : t("staleOlderThanSpan", { span: spanFromSeconds(thresholdSeconds) });
    case "resync_required":
      return t("staleResync");
    case "paused":
      return t("stalePaused");
    default:
      return cause.replaceAll("_", " ");
  }
}

/** The sources behind a stale result, oldest first as the API sends them. */
export function staleSources(run: Pick<Run, "freshness">): readonly StaleSource[] {
  return run.freshness.state === "stale" ? run.freshness.stale : [];
}

/** The header chip's tail: "last sync 3 h ago (emea.corp)". Empty when the API named no source. */
export function staleChipDetail(run: Pick<Run, "freshness">): string {
  const first = staleSources(run)[0];
  if (first === undefined) return "";
  const more = staleSources(run).length - 1;
  return t("staleChipDetail", {
    age: ageFromSeconds(first.ageSeconds),
    name: first.connectionName,
    more,
  });
}

export const formatCount = formatNumber;
export const formatTime = formatDateTime;

/** The words for a typed failure reason of a run (ReportFailureReason). The API's own message is the fallback. */
export function failureText(reason: string, message: string): string {
  switch (reason) {
    case "query_timeout":
      return t("failQueryTimeout");
    case "row_cap_exceeded":
      return t("failRowCap");
    case "per_dc_read_cap_exceeded":
      return t("failPerDcCap");
    case "scope_too_large":
      return t("failScopeTooLarge");
    case "connection_unavailable":
      return t("failConnection");
    case "runner_inactive":
      return t("failRunnerInactive");
    case "token_refused":
      return t("failTokenRefused");
    case "definition_retired":
      return t("failDefinitionRetired");
    case "interrupted":
      return t("failInterrupted");
    default:
      return message !== ""
        ? message.charAt(0).toLowerCase() + message.slice(1)
        : t("failInternal");
  }
}

// ---- cells -------------------------------------------------------------------------------

/**
 * A cell as text. Directory strings are returned as they are and rendered as React text, never as
 * HTML. absent is a dash, never is "Never", unknown says its input is missing (FR-09).
 */
export function cellText(cell: Cell, column: ColumnInfo | undefined): string {
  switch (cell.kind) {
    case "text":
    case "integer":
    case "guid":
      return cell.value;
    case "textList":
      return cell.value.join("; ");
    case "boolean":
      return cell.value ? t("yes") : t("no");
    case "time":
      return formatTime(cell.value);
    case "enum":
      return column?.choices.find((c) => c.id === cell.value)?.label ?? cell.value;
    case "absent":
      return "—";
    case "never":
      return t("never");
    case "unknown":
      return t("unknownCell");
  }
}
