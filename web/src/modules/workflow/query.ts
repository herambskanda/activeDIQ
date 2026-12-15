import type { Box, RequestListQuery } from "./types";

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

/** Reads the list's whole state from the address bar; an unknown value falls back to the default. */
export function parseQuery(search: URLSearchParams): RequestListQuery {
  const box = search.get("box");
  const state = search.get("state");
  const priority = search.get("priority");
  const size = Number(search.get("size"));
  return {
    box: BOXES.find((b) => b === box) ?? "to-approve",
    state: STATES.find((s) => s === state) ?? "",
    priority: PRIORITIES.find((p) => p === priority) ?? "",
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
  if (q.limit !== PAGE_SIZES[0]) p.set("size", String(q.limit));
  if (q.cursor !== "") p.set("cursor", q.cursor);
  const s = p.toString();
  return s === "" ? "" : `?${s}`;
}
