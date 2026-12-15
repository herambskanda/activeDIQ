import type { Box, RequestListQuery, SortKey } from "./types";

export const PAGE_SIZES = [25, 50, 100] as const;
const SORTS: readonly SortKey[] = ["number", "title", "state", "requestedBy", "raisedAt"];
const BOXES: readonly Box[] = ["approve", "mine", "all"];

/** Reads the list's whole state from the address bar; an unknown value falls back to the default. */
export function parseQuery(search: URLSearchParams): RequestListQuery {
  const box = search.get("box");
  const sort = search.get("sort");
  const size = Number(search.get("size"));
  return {
    box: BOXES.find((b) => b === box) ?? "approve",
    q: search.get("q") ?? "",
    state: search.get("state") ?? "",
    kind: search.get("kind") ?? "",
    requestedBy: search.get("by") ?? "",
    sort: SORTS.find((s) => s === sort) ?? "raisedAt",
    order: search.get("order") === "asc" ? "asc" : "desc",
    limit: PAGE_SIZES.find((n) => n === size) ?? PAGE_SIZES[0],
    cursor: search.get("cursor") ?? "",
  };
}

/** The address-bar form of a query; defaults are left out so the URL stays short. */
export function formatQuery(q: RequestListQuery): string {
  const p = new URLSearchParams();
  if (q.box !== "approve") p.set("box", q.box);
  if (q.q !== "") p.set("q", q.q);
  if (q.state !== "") p.set("state", q.state);
  if (q.kind !== "") p.set("kind", q.kind);
  if (q.requestedBy !== "") p.set("by", q.requestedBy);
  if (q.sort !== "raisedAt") p.set("sort", q.sort);
  if (q.order !== "desc") p.set("order", q.order);
  if (q.limit !== PAGE_SIZES[0]) p.set("size", String(q.limit));
  if (q.cursor !== "") p.set("cursor", q.cursor);
  const s = p.toString();
  return s === "" ? "" : `?${s}`;
}
