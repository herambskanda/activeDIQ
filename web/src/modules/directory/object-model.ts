// The object page's logic with no React in it: which address names an object, which tab is open, how a
// failure is explained, and the facts the Overview shows. Every value comes from the API's DirectoryObject;
// a fact the sync did not read is "Not known" or "Not set", never a guess (CLAUDE.md rule 6).
import { ApiError } from "../../api/client";
import type { components } from "../../api/schema.gen";
import { formatDateTime } from "../../app/i18n";
import { t } from "./messages";
import type { Failure } from "./search-model";

export type DirectoryObject = components["schemas"]["DirectoryObject"];

/** The object kinds this build serves a page for. */
export type ObjectUrlKind = "users";

const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * The object an address names: `/directory/users/{guid}`. A GUID only; a DN or any other text is refused
 * here so no request is made for it. The GUID is returned in lower case.
 */
export function objectRouteOf(
  pathname: string,
): { readonly kind: ObjectUrlKind; readonly guid: string } | undefined {
  const m = /^\/directory\/(users)\/([^/]+)$/.exec(pathname);
  if (m === null || m[2] === undefined || !GUID.test(m[2])) return undefined;
  return { kind: "users", guid: m[2].toLowerCase() };
}

export type ObjectTab = "overview" | "attributes" | "history";

/** The tab in the address bar; an unknown or unbuilt one is the Overview. */
export function objectTabOf(raw: string | null): ObjectTab {
  return raw === "attributes" || raw === "history" ? raw : "overview";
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

/** The Overview's cards for a user: stored facts only. Office and SID are not in the API, so they are not shown. */
export function overviewRows(o: DirectoryObject): readonly FactCard[] {
  return [
    {
      title: t("objCardSignIn"),
      rows: [
        { label: t("objLblEnabled"), value: yesNo(o.enabled) },
        { label: t("objLblLocked"), value: yesNo(o.locked) },
        { label: t("objLblPwdExpires"), value: when(o.passwordExpiresAt) },
      ],
    },
    {
      title: t("objCardAccount"),
      rows: [
        { label: t("objLblLogon"), value: text(o.samAccountName) },
        { label: t("objLblUpn"), value: text(o.upn) },
        { label: t("objLblMail"), value: text(o.mail) },
        { label: t("objLblAcctExpires"), value: when(o.accountExpiresAt) },
      ],
    },
    {
      title: t("objCardOrg"),
      rows: [
        { label: t("objLblTitle"), value: text(o.title) },
        { label: t("objLblDepartment"), value: text(o.department) },
        { label: t("objLblCompany"), value: text(o.company) },
        { label: t("objLblManager"), value: text(o.manager) },
      ],
    },
    {
      title: t("objCardDirectory"),
      rows: [
        { label: t("objLblContainer"), value: text(o.parentName) },
        { label: t("objLblConnection"), value: text(o.connection.name) },
        { label: t("objLblLastSynced"), value: when(o.lastSyncedAt) },
      ],
    },
  ];
}
