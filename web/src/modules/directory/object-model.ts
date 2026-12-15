// The object page's logic with no React in it: which address names an object, which tab is open, how a
// failure is explained, and the facts the Overview shows. Every value comes from the API's DirectoryObject;
// a fact the sync did not read is "Not known" or "Not set", never a guess (CLAUDE.md rule 6).
import { ApiError } from "../../api/client";
import type { components } from "../../api/schema.gen";
import { formatDateTime } from "../../app/i18n";
import { objectName } from "../../app/object-name";
import { t } from "./messages";
import type { Failure } from "./search-model";

export type DirectoryObject = components["schemas"]["DirectoryObject"];

/** The object kinds the page serves, as the address and the API spell them. */
const URL_KINDS = ["users", "groups", "computers", "contacts"] as const;
export type ObjectUrlKind = (typeof URL_KINDS)[number];

const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * The object an address names: `/directory/{kind}/{guid}`. A GUID only; a DN or any other text is refused
 * here so no request is made for it. The GUID is returned in lower case.
 */
export function objectRouteOf(
  pathname: string,
): { readonly kind: ObjectUrlKind; readonly guid: string } | undefined {
  const m = /^\/directory\/([^/]+)\/([^/]+)$/.exec(pathname);
  const kind = URL_KINDS.find((k) => k === m?.[1]);
  const guid = m?.[2];
  if (kind === undefined || guid === undefined || !GUID.test(guid)) return undefined;
  return { kind, guid: guid.toLowerCase() };
}

export type ObjectTab = "members" | "overview" | "attributes" | "history";

/** The tab a kind opens on: a group on its members, every other kind on the Overview. */
export const defaultTabOf = (kind: ObjectUrlKind): ObjectTab =>
  kind === "groups" ? "members" : "overview";

/** The tab in the address bar; one the kind does not have is its default. */
export function objectTabOf(kind: ObjectUrlKind, raw: string | null): ObjectTab {
  return raw === "attributes" || raw === "history" ? raw : defaultTabOf(kind);
}

export type ObjectFailureKind =
  "not-found" | "unauthenticated" | "denied" | "rate-limited" | "unreachable" | "error";

export interface ObjectFailure extends Omit<Failure, "kind"> {
  readonly kind: ObjectFailureKind;
}

/** The server answered successfully but not with an object this page can read. */
export class MalformedObjectError extends Error {
  readonly traceId: string | undefined;
  constructor(traceId: string | undefined) {
    super("malformed object answer");
    this.name = "MalformedObjectError";
    this.traceId = traceId;
  }
}

/**
 * What the page says about a failed read. A 404 is one message whatever the cause (missing, hidden, another
 * tenant, another kind) and never says the object exists (D2). Nothing here repeats the GUID or the address.
 */
export function objectFailureOf(error: unknown): ObjectFailure {
  if (error instanceof MalformedObjectError) {
    return {
      kind: "error",
      title: t("objErrorTitle"),
      detail: t("objMalformedDetail"),
      ...(error.traceId === undefined ? {} : { traceId: error.traceId }),
    };
  }
  if (error instanceof ApiError) {
    const traceId = typeof error.problem.traceId === "string" ? error.problem.traceId : undefined;
    const withId = traceId === undefined ? {} : { traceId };
    switch (error.status) {
      case 404:
        return {
          kind: "not-found",
          title: t("objNotFoundTitle"),
          detail: t("objNotFoundDetail"),
          ...withId,
        };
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
          title: t("objDeniedTitle"),
          detail: t("objDeniedDetail"),
          ...withId,
        };
      case 429:
        return { kind: "rate-limited", title: t("rateTitle"), detail: t("rateDetail"), ...withId };
      default:
        return { kind: "error", title: t("objErrorTitle"), detail: t("objErrorDetail"), ...withId };
    }
  }
  return { kind: "unreachable", title: t("unreachableTitle"), detail: t("unreachableDetail") };
}

/** Checks the fields the page cannot do without; anything less is a malformed answer, not an object. */
export function readObject(data: unknown, traceId: string | undefined): DirectoryObject {
  const o = data as Partial<DirectoryObject> | null | undefined;
  if (
    typeof o !== "object" ||
    o === null ||
    typeof o.objectGuid !== "string" ||
    typeof o.displayName !== "string" ||
    typeof o.dn !== "string" ||
    typeof o.connection?.id !== "string" ||
    (o.state !== "live" && o.state !== "deleted")
  ) {
    throw new MalformedObjectError(traceId);
  }
  return o as DirectoryObject;
}

export interface FactRow {
  readonly label: string;
  readonly value: string;
}
export interface FactCard {
  readonly title: string;
  readonly rows: readonly FactRow[];
}

const text = (v: string | undefined): string => (v === undefined || v === "" ? t("objNotSet") : v);
const yesNo = (v: boolean | null | undefined): string =>
  v === undefined || v === null ? t("objNotKnown") : v ? t("objYes") : t("objNo");
const when = (v: string | undefined): string =>
  v === undefined ? t("objNotSet") : formatDateTime(v);

const scopeLabel = (v: string | undefined): string =>
  v === "global"
    ? t("objScopeGlobal")
    : v === "domain_local"
      ? t("objScopeDomainLocal")
      : v === "universal"
        ? t("objScopeUniversal")
        : t("objNotKnown");
const groupTypeLabel = (v: string | undefined): string =>
  v === "security"
    ? t("objGroupSecurity")
    : v === "distribution"
      ? t("objGroupDistribution")
      : t("objNotKnown");

const row = (label: string, value: string): FactRow => ({ label, value });

/** The last card of every Overview: where the object sits and when it was read. */
function directoryCard(o: DirectoryObject, withContainer: boolean): FactCard {
  return {
    title: t("objCardDirectory"),
    rows: [
      ...(withContainer ? [row(t("objLblContainer"), text(o.parentName))] : []),
      row(t("objLblConnection"), text(o.connection.name)),
      row(t("objLblLastSynced"), when(o.lastSyncedAt)),
    ],
  };
}

/**
 * The Overview's cards: stored facts only, and only those the API answers for the kind. Office is not in
 * the API, and contacts carry no container, so they are not shown. A group has no Overview.
 */
export function overviewRows(kind: ObjectUrlKind, o: DirectoryObject): readonly FactCard[] {
  // A deleted object keeps no attributes: the header has its name and DN, this card what else is retained.
  if (o.state === "deleted") return [directoryCard(o, false)];
  if (kind === "computers") {
    return [
      {
        title: t("objCardComputer"),
        rows: [
          row(t("objLblOs"), text(o.operatingSystem)),
          row(t("objLblEnabled"), yesNo(o.enabled)),
          row(t("objLblLogon"), text(o.samAccountName)),
        ],
      },
      directoryCard(o, true),
    ];
  }
  if (kind === "contacts") {
    return [
      {
        title: t("objCardContact"),
        rows: [row(t("objLblMail"), text(o.mail)), row(t("objLblCompany"), text(o.company))],
      },
      directoryCard(o, false),
    ];
  }
  return [
    {
      title: t("objCardSignIn"),
      rows: [
        row(t("objLblEnabled"), yesNo(o.enabled)),
        row(t("objLblLocked"), yesNo(o.locked)),
        row(t("objLblPwdExpires"), when(o.passwordExpiresAt)),
      ],
    },
    {
      title: t("objCardAccount"),
      rows: [
        row(t("objLblLogon"), text(o.samAccountName)),
        row(t("objLblUpn"), text(o.upn)),
        row(t("objLblMail"), text(o.mail)),
        row(t("objLblAcctExpires"), when(o.accountExpiresAt)),
      ],
    },
    {
      title: t("objCardOrg"),
      rows: [
        row(t("objLblTitle"), text(o.title)),
        row(t("objLblDepartment"), text(o.department)),
        row(t("objLblCompany"), text(o.company)),
        row(t("objLblManager"), text(o.manager)),
      ],
    },
    directoryCard(o, true),
  ];
}

/** The stored attributes of the kind, before the GUID and DN every kind ends with. */
export function attributeRows(kind: ObjectUrlKind, o: DirectoryObject): readonly FactRow[] {
  const names = [row(t("objLblDisplayName"), o.displayName), row(t("objLblName"), o.name)];
  const logon = row(t("objLblLogon"), text(o.samAccountName));
  switch (kind) {
    case "groups":
      return [
        ...names,
        logon,
        row(t("objLblGroupScope"), scopeLabel(o.groupScope)),
        row(t("objLblGroupType"), groupTypeLabel(o.groupType)),
      ];
    case "computers":
      return [
        ...names,
        logon,
        row(t("objLblOs"), text(o.operatingSystem)),
        row(t("objLblContainer"), text(o.parentName)),
      ];
    case "contacts":
      return [
        ...names,
        row(t("objLblMail"), text(o.mail)),
        row(t("objLblCompany"), text(o.company)),
      ];
    case "users":
      return [
        ...names,
        logon,
        row(t("objLblUpn"), text(o.upn)),
        row(t("objLblMail"), text(o.mail)),
        row(t("objLblTitle"), text(o.title)),
        row(t("objLblDepartment"), text(o.department)),
        row(t("objLblCompany"), text(o.company)),
        row(t("objLblManager"), text(o.manager)),
        row(t("objLblContainer"), text(o.parentName)),
      ];
  }
}

/**
 * The line under the name: the kind, then what tells this object apart. A fact that only repeats
 * the name shown above it (an account name equal to the display name) is left out.
 */
export function identityLine(
  kind: ObjectUrlKind,
  o: DirectoryObject,
  name: string = objectName(o),
): string {
  const parts: Record<ObjectUrlKind, readonly (string | undefined)[]> = {
    users: [t("objTypeUser"), o.samAccountName, o.upn ?? o.mail],
    groups: [
      t("objTypeGroup"),
      o.samAccountName,
      o.groupScope === undefined ? undefined : scopeLabel(o.groupScope),
      o.groupType === undefined ? undefined : groupTypeLabel(o.groupType),
    ],
    computers: [t("objTypeComputer"), o.samAccountName, o.operatingSystem],
    contacts: [t("objTypeContact"), o.mail, o.company],
  };
  const shown = name.trim().toLowerCase();
  return parts[kind]
    .filter((x) => x !== undefined && x !== "" && x.trim().toLowerCase() !== shown)
    .join(" · ");
}

/** Up to two initials of a name, for the avatar: the first letters of its first two words. */
export function initialsOf(name: string): string {
  const words = name.split(/[\s,._-]+/).filter((w) => w !== "");
  return words
    .slice(0, 2)
    .map((w) => Array.from(w)[0] ?? "")
    .join("")
    .toUpperCase();
}

const MEMBER_ROUTE: Readonly<Record<string, ObjectUrlKind | undefined>> = {
  user: "users",
  inetorgperson: "users",
  group: "groups",
  computer: "computers",
  contact: "contacts",
};

/** Where a group member opens: its object page, on the connection the group was read on. Kinds with no page (gMSA, OU, ...) have none. */
export function memberHref(
  m: { readonly kind: string; readonly objectGuid: string },
  connection: string | undefined,
): string | undefined {
  const kind = MEMBER_ROUTE[m.kind];
  if (kind === undefined || objectRouteOf(`/directory/${kind}/${m.objectGuid}`) === undefined) {
    return undefined;
  }
  const q = connection === undefined ? "" : `?connection=${encodeURIComponent(connection)}`;
  return `/directory/${kind}/${m.objectGuid.toLowerCase()}${q}`;
}
