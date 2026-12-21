import { Fragment, type ReactNode, useEffect, useRef, useState } from "react";

import { objectName } from "../../app/object-name";
import { api } from "../../api/client";
import { formatDateTime } from "../../app/i18n";
import { navigate, useLocation } from "../../app/location";
import {
  Banner,
  Button,
  Card,
  Chip,
  PageHeader,
  Skeleton,
  StatePanel,
  Tabs,
} from "../../ds/components";
import "./object-page.css";
import { t } from "./messages";
import {
  attributeRows,
  defaultTabOf,
  type DirectoryObject,
  identityLine,
  initialsOf,
  objectRouteOf,
  type ObjectTab,
  objectTabOf,
  type ObjectUrlKind,
  overviewRows,
} from "./object-model";
import { GroupMembersTab } from "./group-members";
import { ObjectHistoryTab, RecentChanges, type Subject } from "./object-history";
import { SEARCH_PATH, USERS_PATH } from "./search-results-model";
import { useDirectoryObject } from "./use-directory-object";
import type { ApiClient } from "./use-directory-search";

/** How long a read may take before the header skeleton shows (spec 8.1): a quick read never flashes one. */
export const OBJECT_LOADING_DELAY_MS = 300;
/** How long "Copied" stays (spec 8.1). */
const COPIED_MS = 2000;

/**
 * The object page (`/directory/{kind}/{guid}`, IA section 6) for users, groups, computers and contacts:
 * identity header, Overview (Members for a group), Attributes and History. The tab and the connection live in the address bar. Every value shown is a field of the
 * API's DirectoryObject; an object the caller may not read, or that does not exist, is one message (D2).
 */
export function ObjectPage({ client = api }: { readonly client?: ApiClient }) {
  const { pathname, search } = useLocation();
  const route = objectRouteOf(pathname);
  const connection = search.get("connection") ?? undefined;
  // An address that names no object fails before any tab is drawn, so the kind used for it is never seen.
  const kind = route?.kind ?? "users";
  const tab = objectTabOf(kind, search.get("tab"));
  const { state, retry } = useDirectoryObject(
    client,
    route === undefined ? undefined : { ...route, connection },
  );

  const [slow, setSlow] = useState(false);
  const loading = state.status === "loading";
  useEffect(() => {
    setSlow(false);
    if (!loading) return;
    const timer = setTimeout(() => setSlow(true), OBJECT_LOADING_DELAY_MS);
    return () => clearTimeout(timer);
  }, [loading, route?.guid]);

  const setTab = (next: string) => {
    const params = new URLSearchParams(window.location.search);
    if (next === defaultTabOf(kind)) params.delete("tab");
    else params.set("tab", next);
    const q = params.toString();
    navigate(window.location.pathname + (q === "" ? "" : `?${q}`), { replace: true });
  };

  if (state.status === "loading") {
    return (
      <main className="diq-page" aria-busy="true">
        {slow && <Skeleton label={t("objLoading")} rows={5} />}
      </main>
    );
  }
  if (state.status === "failed") {
    const f = state.failure;
    return (
      <main className="diq-page">
        <StatePanel tone={f.kind === "not-found" ? "neutral" : "error"} title={f.title}>
          <p>{f.detail}</p>
          {f.traceId !== undefined && (
            <p>
              {t("traceId")} <span className="diq-mono">{f.traceId}</span>
            </p>
          )}
          {f.kind === "not-found" && (
            <Button variant="primary" onClick={() => navigate(SEARCH_PATH)}>
              {t("objBackToSearch")}
            </Button>
          )}
          {f.kind === "unauthenticated" && (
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
          {(f.kind === "rate-limited" || f.kind === "unreachable" || f.kind === "error") && (
            <Button variant="primary" onClick={retry}>
              {t("objTryAgain")}
            </Button>
          )}
        </StatePanel>
      </main>
    );
  }
  return (
    <Loaded
      kind={kind}
      object={state.object}
      tab={tab}
      setTab={setTab}
      client={client}
      search={search}
      connection={connection}
    />
  );
}

function Loaded({
  kind,
  object: o,
  tab,
  setTab,
  client,
  search,
  connection,
}: {
  readonly kind: ObjectUrlKind;
  readonly object: DirectoryObject;
  readonly tab: ObjectTab;
  readonly setTab: (id: string) => void;
  readonly client: ApiClient;
  readonly search: URLSearchParams;
  readonly connection: string | undefined;
}) {
  // The history is read for the connection the object page was opened on, else for the one the object read chose.
  const subject = { kind, guid: o.objectGuid, connection: connection ?? o.connection.id };
  const deleted = o.state === "deleted";
  // Only users have a list page to go back to; the other kinds name their kind without a link.
  const crumb: Record<ObjectUrlKind, { label: string; to?: string }> = {
    users: { label: t("objKindUsers"), to: USERS_PATH },
    groups: { label: t("objKindGroups") },
    computers: { label: t("objKindComputers") },
    contacts: { label: t("objKindContacts") },
  };
  const kindTag: Record<ObjectUrlKind, string> = {
    users: t("objTypeUser"),
    groups: t("objTypeGroup"),
    computers: t("objTypeComputer"),
    contacts: t("objTypeContact"),
  };
  const first =
    kind === "groups"
      ? {
          id: "members",
          label: t("objTabMembers"),
          panel: <GroupMembersTab client={client} subject={subject} search={search} object={o} />,
        }
      : {
          id: "overview",
          label: t("objTabOverview"),
          panel: (
            <Overview
              object={o}
              client={client}
              subject={subject}
              onViewAll={() => setTab("history")}
            />
          ),
        };
  return (
    <main className="diq-page">
      <PageHeader
        breadcrumb={{
          label: t("objBreadcrumb"),
          items: [{ label: t("objDirectory") }, crumb[kind], { label: objectName(o) }],
        }}
        title={
          <span className="obj-title">
            <span className="obj-avatar" aria-hidden="true">
              {initialsOf(objectName(o))}
            </span>
            <span className="obj-title__name">{objectName(o)}</span>
            <span className="obj-kindtag">{kindTag[kind]}</span>
          </span>
        }
        subtitle={identityLine(kind, o)}
      />
      <Card>
        <div className="obj-idblock">
          <div className="obj-chips">
            {o.enabled === true && <Chip tone="ok">{t("objEnabled")}</Chip>}
            {o.enabled === false && <Chip tone="muted">{t("objDisabled")}</Chip>}
            {o.locked === true && <Chip tone="warn">{t("objLockedChip")}</Chip>}
            {deleted && <Chip tone="crit">{t("objDeletedChip")}</Chip>}
          </div>
          <Identifier label={t("objDn")} value={o.dn} what={t("objWhatDn")} />
          <details className="obj-more">
            <summary>{t("objMoreIds")}</summary>
            <Identifier label={t("objGuid")} value={o.objectGuid} what={t("objWhatGuid")} />
            {o.sid !== undefined && (
              <Identifier label={t("objSid")} value={o.sid} what={t("objWhatSid")} />
            )}
          </details>
          {o.ambiguous === true && <p className="diq-hint">{t("objAmbiguous")}</p>}
        </div>
      </Card>
      <Banners object={o} />
      <Tabs
        label={t("objTabs")}
        value={tab}
        onChange={setTab}
        tabs={[
          first,
          {
            id: "attributes",
            label: t("objTabAttributes"),
            panel: <Attributes kind={kind} object={o} deleted={deleted} />,
          },
          {
            id: "history",
            label: t("objTabHistory"),
            panel: <ObjectHistoryTab client={client} subject={subject} search={search} />,
          },
        ]}
      />
    </main>
  );
}

/** One banner at a time: deleted outranks stale (spec 8.6). */
function Banners({ object: o }: { readonly object: DirectoryObject }) {
  if (o.state === "deleted") {
    return (
      <Banner tone="warn" title={t("objDeletedBanner")}>
        {t("objDeletedBannerText")}
      </Banner>
    );
  }
  const names = o.stale?.connections ?? [];
  if (names.length === 0) return null;
  const connections = names.join(", ");
  return (
    <Banner
      tone="warn"
      title={
        o.asOf
          ? t("objStaleBanner", { when: formatDateTime(o.asOf), connections })
          : t("objStaleNoTime", { connections })
      }
    />
  );
}

function Overview({
  object: o,
  client,
  subject,
  onViewAll,
}: {
  readonly object: DirectoryObject;
  readonly client: ApiClient;
  readonly subject: Subject;
  readonly onViewAll: () => void;
}) {
  return (
    <div className="obj-cards">
      {overviewRows(subject.kind, o).map((card) => (
        <Card key={card.title} title={card.title}>
          <dl className="obj-facts">
            {card.rows.map((r) => (
              <Fact key={r.label} label={r.label}>
                {r.value}
              </Fact>
            ))}
          </dl>
        </Card>
      ))}
      <RecentChanges client={client} subject={subject} onViewAll={onViewAll} />
    </div>
  );
}

function Attributes({
  kind,
  object: o,
  deleted,
}: {
  readonly kind: ObjectUrlKind;
  readonly object: DirectoryObject;
  readonly deleted: boolean;
}) {
  if (deleted) return <StatePanel>{t("objAttributesGone")}</StatePanel>;
  return (
    <Card title={t("objAttributesCaption")}>
      <dl className="obj-facts">
        {attributeRows(kind, o).map((r) => (
          <Fact key={r.label} label={r.label}>
            {r.value}
          </Fact>
        ))}
        <Fact label={t("objGuid")}>
          <Identifier value={o.objectGuid} what={t("objWhatGuid")} />
        </Fact>
        {o.sid !== undefined && (
          <Fact label={t("objSid")}>
            <Identifier value={o.sid} what={t("objWhatSid")} />
          </Fact>
        )}
        <Fact label={t("objDn")}>
          <Identifier value={o.dn} what={t("objWhatDn")} />
        </Fact>
      </dl>
      <p className="obj-note">{t("objAttributesNote")}</p>
    </Card>
  );
}

function Fact({ label, children }: { readonly label: string; readonly children: ReactNode }) {
  return (
    <>
      <dt>{label}</dt>
      <dd>{typeof children === "string" ? breakAfterAt(children) : children}</dd>
    </>
  );
}

/** A mono identifier with a real Copy button that says Copied for two seconds. */
function Identifier({
  label,
  value,
  what,
}: {
  readonly label?: string;
  readonly value: string;
  readonly what: string;
}) {
  const [state, setState] = useState<"idle" | "copied" | "failed">("idle");
  const timer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  useEffect(() => () => clearTimeout(timer.current), []);
  const copy = () => {
    const done = (s: "copied" | "failed") => {
      setState(s);
      clearTimeout(timer.current);
      timer.current = setTimeout(() => setState("idle"), COPIED_MS);
    };
    navigator.clipboard.writeText(value).then(
      () => done("copied"),
      () => done("failed"),
    );
  };
  return (
    <span className="obj-id">
      {label !== undefined && <span className="obj-id__label">{label}</span>}
      <span className="diq-mono">{value}</span>
      <Button aria-label={t("objCopyLabel", { what })} onClick={copy}>
        {state === "copied"
          ? t("objCopied")
          : state === "failed"
            ? t("objCopyFailed")
            : t("objCopy")}
      </Button>
      <span className="diq-sr-only" role="status">
        {state === "copied" ? t("objCopied") : ""}
      </span>
    </span>
  );
}

/** A line break may fall after "@", so an address wraps between its name and domain and never mid-word. */
function breakAfterAt(value: string): ReactNode {
  const parts = value.split("@");
  if (parts.length === 1) return value;
  return parts.map((part, i) => (
    <Fragment key={i}>
      {i > 0 && <wbr />}
      {i > 0 ? `@${part}` : part}
    </Fragment>
  ));
}
