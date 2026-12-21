import type { ChipTone } from "../../ds/components";
import type { AuditEvent, Filters } from "./api";
import { NO_FILTERS } from "./api";
import { t } from "./messages";

const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const DATE = /^\d{4}-\d{2}-\d{2}$/;

/** The filters in the address: `?dc=&credential=&target=&from=&to=`. A malformed date or GUID is dropped. */
export function filtersOf(search: URLSearchParams): Filters {
  const get = (k: string) => (search.get(k) ?? "").trim();
  const date = (v: string) => (DATE.test(v) && !Number.isNaN(Date.parse(v)) ? v : "");
  return {
    dc: get("dc"),
    credentialId: get("credential"),
    target: GUID.test(get("target")) ? get("target").toLowerCase() : "",
    from: date(get("from")),
    to: date(get("to")),
  };
}

export function searchOf(f: Filters): string {
  const p = new URLSearchParams();
  if (f.dc !== "") p.set("dc", f.dc);
  if (f.credentialId !== "") p.set("credential", f.credentialId);
  if (f.target !== "") p.set("target", f.target);
  if (f.from !== "") p.set("from", f.from);
  if (f.to !== "") p.set("to", f.to);
  const s = p.toString();
  return s === "" ? "" : `?${s}`;
}

export const isFiltered = (f: Filters) =>
  (Object.keys(NO_FILTERS) as (keyof Filters)[]).some((k) => f[k] !== "");

/** The first problem with a draft, per field, or none. */
export function draftErrors(d: Filters): Partial<Record<"target" | "to", string>> {
  const e: Partial<Record<"target" | "to", string>> = {};
  if (d.target.trim() !== "" && !GUID.test(d.target.trim())) e.target = t("errTarget");
  if (d.from !== "" && d.to !== "" && d.to < d.from) e.to = t("errRange");
  return e;
}

export function outcomeChip(outcome: string): { tone: ChipTone; text: string } {
  switch (outcome) {
    case "success":
      return { tone: "ok", text: t("outcomeSuccess") };
    case "failure":
      return { tone: "crit", text: t("outcomeFailure") };
    case "denied":
      return { tone: "warn", text: t("outcomeDenied") };
    default:
      return { tone: "muted", text: outcome };
  }
}

const KIND_PATH: Readonly<Record<string, string | undefined>> = {
  user: "users",
  inetorgperson: "users",
  group: "groups",
  computer: "computers",
  contact: "contacts",
};

/** Where the target's object page is, when the event names a kind that has one. */
export function targetHref(e: AuditEvent): string | undefined {
  if (e.target === undefined || !GUID.test(e.target)) return undefined;
  const kind = KIND_PATH[(e.targetClass ?? "").toLowerCase()];
  if (kind === undefined) return undefined;
  const q = e.connection === undefined ? "" : `?connection=${encodeURIComponent(e.connection)}`;
  return `/directory/${kind}/${e.target.toLowerCase()}${q}`;
}

export const viaText = (e: AuditEvent): string | undefined =>
  e.via.length === 0 ? undefined : t("via", { names: e.via.map((p) => p.id).join(", ") });
