// The History tab's logic with no React in it: what one change says, who made it, the type facet, the filter
// text in the address bar, and checking the server's answer. Every word about a change comes from an
// ObjectChange field; a fact the API does not hold (who, an old DN) is said to be not recorded, never guessed.
import type { components } from "../../api/schema.gen";
import { formatDateTime } from "../../app/i18n";
import { MalformedObjectError } from "./object-model";
import { t } from "./messages";

export type ObjectHistory = components["schemas"]["ObjectHistory"];
export type ObjectChange = components["schemas"]["ObjectChange"];

/** The page size of the History tab (the API default) and of Recent changes on the Overview (plan section 6). */
export const HISTORY_PAGE_SIZE = 50;
export const RECENT_CHANGES_LIMIT = 5;
/** How long typing in the filter box waits before the server is asked. */
export const HISTORY_FILTER_DEBOUNCE_MS = 300;
/** The API's limit on `q` (maxLength 256). */
export const HISTORY_FILTER_MAX = 256;

/** The URL parameters of the tab: `hq` is the filter text, `htype` the type facet (one ObjectChangeKind). */
export const HISTORY_Q_PARAM = "hq";
export const HISTORY_TYPE_PARAM = "htype";

/** The ObjectChangeKind values the facet offers, in the order a person thinks of them. */
export const CHANGE_KINDS = [
  "created",
  "edited",
  "moved",
  "renamed",
  "deleted",
  "credential",
  "permissions",
  "unknown",
] as const;
export type KnownChangeKind = (typeof CHANGE_KINDS)[number];

const isKnownKind = (v: string | null): v is KnownChangeKind =>
  v !== null && (CHANGE_KINDS as readonly string[]).includes(v);

/** The facet in the address bar; anything that is not one of the kinds is "all" (undefined). */
export const historyTypeOf = (raw: string | null): KnownChangeKind | undefined =>
  isKnownKind(raw) ? raw : undefined;

/** The filter text in the address bar, cut to what the API accepts. */
export const historyQueryOf = (raw: string | null): string =>
  (raw ?? "").slice(0, HISTORY_FILTER_MAX);

export function kindLabel(kind: KnownChangeKind): string {
  switch (kind) {
    case "created":
      return t("histKindCreated");
    case "edited":
      return t("histKindEdited");
    case "moved":
      return t("histKindMoved");
    case "renamed":
      return t("histKindRenamed");
    case "deleted":
      return t("histKindDeleted");
    case "credential":
      return t("histKindCredential");
    case "permissions":
      return t("histKindPermissions");
    case "unknown":
      return t("histKindUnknown");
  }
}

/** Attribute names the sync keeps for its own bookkeeping; they are never something a person edited. */
const INTERNAL_ATTRIBUTES: readonly string[] = ["attrRead"];
const namesOf = (c: ObjectChange): string[] =>
  c.attributesChanged.filter((n) => !INTERNAL_ATTRIBUTES.includes(n));

/** A change that only touched the sync's own bookkeeping is not shown. */
export const isShownChange = (c: ObjectChange): boolean =>
  c.attributesChanged.length === 0 || namesOf(c).length > 0;

/** The first line of an entry: what happened, with attribute names (never values) and the one stored DN. */
export function changeHeadline(c: ObjectChange): string {
  const names = namesOf(c).join(", ");
  switch (c.changeKind) {
    case "created":
      return t("histCreated");
    case "deleted":
      return t("histDeleted");
    case "moved":
      return c.dn === null ? t("histMovedNoDn") : t("histMoved", { dn: c.dn });
    case "renamed":
      return c.dn === null ? t("histRenamedNoDn") : t("histRenamed", { dn: c.dn });
    case "edited":
      return names === "" ? t("histEdited") : t("histEditedAttrs", { names });
    case "credential":
      return names === "" ? t("histCredential") : t("histCredentialAttrs", { names });
    case "permissions":
      return names === "" ? t("histPermissions") : t("histPermissionsAttrs", { names });
    default:
      return names === "" ? t("histChanged") : t("histChangedAttrs", { names });
  }
}

/** Who made it. Only an activeDIQ operation names a principal; anything else is "not recorded" (spec rule 6). */
export function actorLine(c: ObjectChange): string {
  return c.actor.kind === "activediq" && c.actor.principal !== undefined && c.actor.principal !== ""
    ? t("histViaActiveDiq", { principal: c.actor.principal })
    : t("histWhoNotRecorded");
}

/** "observed <when>": the time activeDIQ saw the change, never a domain controller's clock. */
export const observedLine = (c: ObjectChange): string =>
  t("histObserved", { when: formatDateTime(c.observedAt) });

/** The member-count line of a group change; undefined when the change moved no members. */
export function memberCountsLine(c: ObjectChange): string | undefined {
  const added = c.membersAdded + c.membersAddedOutOfScope;
  const removed = c.membersRemoved + c.membersRemovedOutOfScope;
  if (added === 0 && removed === 0) return undefined;
  const hidden = c.membersAddedOutOfScope + c.membersRemovedOutOfScope;
  return t(hidden === 0 ? "histMembers" : "histMembersHidden", {
    added,
    removed,
    hidden,
  });
}

/** The retention line under the timeline; the date is shown when the API knows it. */
export function retentionLine(h: ObjectHistory): string {
  return h.retention.since === null
    ? t("histRetention")
    : t("histRetentionSince", { when: formatDateTime(h.retention.since) });
}

/** Checks the fields the tab cannot do without; anything less is a malformed answer, not a history. */
export function readHistory(data: unknown, traceId: string | undefined): ObjectHistory {
  const h = data as Partial<ObjectHistory> | null | undefined;
  if (
    typeof h !== "object" ||
    h === null ||
    !Array.isArray(h.items) ||
    (h.nextCursor !== null && typeof h.nextCursor !== "string") ||
    typeof h.retention !== "object" ||
    h.retention === null ||
    !h.items.every(
      (c) =>
        typeof c === "object" &&
        c !== null &&
        typeof c.changeId === "string" &&
        typeof c.changeKind === "string" &&
        typeof c.observedAt === "string" &&
        Array.isArray(c.attributesChanged) &&
        typeof c.actor === "object" &&
        c.actor !== null,
    )
  ) {
    throw new MalformedObjectError(traceId);
  }
  return h as ObjectHistory;
}
