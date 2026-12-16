import type { Box, RequestListQuery, Sort, SortKey } from "./types";

/** The server caps a page at 50; these are the sizes the pager offers. */
export const PAGE_SIZES = [25, 50] as const;
const BOXES: readonly Box[] = ["to-approve", "mine", "all"];
/** The contract's closed filter values (RequestStateQuery, RequestPriorityQuery). */
export const STATES = [
  "submitted",
  "in_review",
  "in_approval",
  "approved",
  "awaiting_run",
  "executing",
  "closed",
  "rejected",
  "cancelled",
  "expired",
  "withdrawn",
] as const;
export const PRIORITIES = ["low", "normal", "high", "urgent"] as const;

const SORT_KEYS: readonly SortKey[] = ["number", "kind", "state", "submitted"];
const SORTS: readonly Sort[] = SORT_KEYS.flatMap((k): Sort[] => [k, `-${k}`]);
export const DEFAULT_SORT: Sort = "-submitted";
/** The contract's limits on q and kind (RequestSearch, RequestKindFilter). */
export const SEARCH_MAX = 100;
const KIND = /^[A-Za-z0-9._-]{1,200}$/;

/** Reads the list's whole state from the address bar; an unknown value falls back to the default. */
export function parseQuery(search: URLSearchParams): RequestListQuery {
  const box = search.get("box");
  const state = search.get("state");
  const priority = search.get("priority");
  const kind = search.get("kind") ?? "";
  const sort = search.get("sort");
  const size = Number(search.get("size"));
  return {
    box: BOXES.find((b) => b === box) ?? "to-approve",
    state: STATES.find((s) => s === state) ?? "",
    priority: PRIORITIES.find((p) => p === priority) ?? "",
    kind: KIND.test(kind) ? kind : "",
    q: (search.get("q") ?? "").trim().slice(0, SEARCH_MAX),
    sort: SORTS.find((s) => s === sort) ?? DEFAULT_SORT,
    limit: PAGE_SIZES.find((n) => n === size) ?? PAGE_SIZES[0],
    cursor: search.get("cursor") ?? "",
  };
}

/** The address-bar form of a query; defaults are left out so the URL stays short. */
export function formatQuery(q: RequestListQuery): string {
  const p = new URLSearchParams();
  if (q.box !== "to-approve") p.set("box", q.box);
  if (q.state !== "") p.set("state", q.state);
  if (q.priority !== "") p.set("priority", q.priority);
  if (q.kind !== "") p.set("kind", q.kind);
  if (q.q !== "") p.set("q", q.q);
  if (q.sort !== DEFAULT_SORT) p.set("sort", q.sort);
  if (q.limit !== PAGE_SIZES[0]) p.set("size", String(q.limit));
  if (q.cursor !== "") p.set("cursor", q.cursor);
  const s = p.toString();
  return s === "" ? "" : `?${s}`;
}
