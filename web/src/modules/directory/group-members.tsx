import type { ReactNode } from "react";

import { navigate } from "../../app/location";
import {
  Card,
  type Column,
  Link,
  SegmentedControl,
  Skeleton,
  StatePanel,
  Table,
} from "../../ds/components";
import { t } from "./messages";
import { FailurePanel, type Subject } from "./object-history";
import { type DirectoryObject, memberHref } from "./object-model";
import { type GroupMember, type MembersView, useGroupMembers } from "./use-group-members";
import type { ApiClient } from "./use-directory-search";

/** The URL parameter of the toggle; absent is the direct members. */
const VIEW_PARAM = "mview";

function kindLabel(kind: GroupMember["kind"]): string {
  switch (kind) {
    case "user":
      return t("memKindUser");
    case "inetorgperson":
      return t("memKindInetOrgPerson");
    case "group":
      return t("memKindGroup");
    case "computer":
      return t("memKindComputer");
    case "contact":
      return t("memKindContact");
    case "gmsa":
      return t("memKindGmsa");
    case "fsp":
      return t("memKindFsp");
    case "container":
      return t("memKindContainer");
    case "ou":
      return t("memKindOu");
    default:
      return t("memKindOther");
  }
}

const stateLabel = (enabled: boolean | null): string =>
  enabled === null ? "" : enabled ? t("objEnabled") : t("memDisabled");

function columns(
  view: MembersView,
  connection: string | undefined,
): readonly Column<GroupMember>[] {
  const base: Column<GroupMember>[] = [
    {
      key: "name",
      header: t("memName"),
      rowHeader: true,
      cell: (m) => {
        const href = memberHref(m, connection);
        return href === undefined ? m.name : <Link to={href}>{m.name}</Link>;
      },
      title: (m) => m.name,
    },
    { key: "type", header: t("memType"), cell: (m) => kindLabel(m.kind) },
    { key: "state", header: t("memState"), cell: (m) => stateLabel(m.enabled) },
  ];
  if (view === "effective") {
    base.push({ key: "via", header: t("memVia"), wrap: true, cell: (m) => m.viaPath.join(" → ") });
  }
  return base;
}

/**
 * The Members tab of a group: the first 100 members by name, direct or effective, with the counts of those the
 * caller may see. There is no paging past 100, and the page says so when there are more.
 */
export function GroupMembersTab({
  client,
  subject,
  search,
  object,
}: {
  readonly client: ApiClient;
  readonly subject: Subject;
  readonly search: URLSearchParams;
  readonly object: DirectoryObject;
}) {
  const view: MembersView = search.get(VIEW_PARAM) === "effective" ? "effective" : "direct";
  const deleted = object.state === "deleted";
  const { state, retry } = useGroupMembers(
    client,
    deleted ? undefined : { guid: subject.guid, connection: subject.connection, view },
  );
  if (deleted) return <StatePanel>{t("memDeleted")}</StatePanel>;

  const setView = (next: string | null) => {
    const params = new URLSearchParams(window.location.search);
    if (next === "effective") params.set(VIEW_PARAM, next);
    else params.delete(VIEW_PARAM);
    const q = params.toString();
    navigate(window.location.pathname + (q === "" ? "" : `?${q}`), { replace: true });
  };

  // The counts come with either view, so the last answer keeps them on the toggle while the other loads.
  const counts = state.counts;
  const tooLarge = state.status === "done" && state.page.directCount === null;
  // A partial count never reads as exact: the labels say "at least" and a line says why.
  const partial =
    state.status === "done" &&
    (view === "direct" ? state.page.directPartial : state.page.effectivePartial) === true;
  let body: ReactNode;
  if (state.status === "loading") {
    body = <Skeleton label={t("memLoading")} rows={5} />;
  } else if (state.status === "failed") {
    body = <FailurePanel failure={state.failure} onRetry={retry} />;
  } else if (tooLarge) {
    body = (
      <StatePanel title={t("memTooLargeTitle")}>
        <p>{t("memTooLargeDetail")}</p>
      </StatePanel>
    );
  } else if (state.page.items.length === 0) {
    body = (
      <StatePanel>
        {t(view === "direct" ? "memEmptyDirect" : "memEmptyEffective")}
        {partial && <p>{t("memPartial")}</p>}
      </StatePanel>
    );
  } else {
    const total = view === "direct" ? state.page.directCount : state.page.effectiveCount;
    body = (
      <>
        <Card flush>
          <Table
            caption={t("memCaption")}
            columns={columns(view, subject.connection)}
            rows={state.page.items}
            rowKey={(m) => m.objectGuid}
          />
        </Card>
        {state.page.more && total !== null && (
          <p className="obj-note">
            {t(partial ? "memShowingAtLeast" : "memShowing", {
              shown: state.page.items.length,
              total,
            })}
          </p>
        )}
        {partial && <p className="obj-note">{t("memPartial")}</p>}
      </>
    );
  }

  return (
    <section aria-label={t("objTabMembers")} aria-busy={state.status === "loading"}>
      {!tooLarge && (
        <SegmentedControl
          className="obj-members__view"
          label={t("memViewLabel")}
          value={view}
          onChange={setView}
          options={[
            {
              value: "direct",
              label:
                counts === undefined
                  ? t("memViewDirect")
                  : t(counts.directPartial ? "memViewDirectAtLeast" : "memViewDirectCount", {
                      count: counts.direct,
                    }),
            },
            {
              value: "effective",
              label:
                counts === undefined
                  ? t("memViewEffective")
                  : t(
                      counts.effectivePartial ? "memViewEffectiveAtLeast" : "memViewEffectiveCount",
                      {
                        count: counts.effective,
                      },
                    ),
            },
          ]}
        />
      )}
      {body}
    </section>
  );
}
