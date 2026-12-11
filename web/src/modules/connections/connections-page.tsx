import { useCallback } from "react";

import "./connections.css";
import { api } from "../../api/client";
import { formatDateTime } from "../../app/i18n";
import {
  Banner,
  Chip,
  type ChipTone,
  Link,
  Skeleton,
  StatePanel,
  Table,
} from "../../ds/components";
import { type ApiClient, countConnections, type Health, listHealth } from "./api";
import { FailurePanel } from "./failure-panel";
import { t } from "./messages";
import { useLoad } from "./use-load";

export const DIRECTORIES_PATH = "/settings/directories";

export const directoryPath = (id: string): string =>
  `${DIRECTORIES_PATH}/${encodeURIComponent(id)}`;

export function healthChip(state: Health["state"]): { tone: ChipTone; text: string } {
  switch (state) {
    case "synced":
      return { tone: "ok", text: t("healthSynced") };
    case "lagging":
      return { tone: "warn", text: t("healthLagging") };
    case "dc_unreachable":
      return { tone: "crit", text: t("healthUnreachable") };
    case "suspended":
      return { tone: "muted", text: t("healthSuspended") };
    default:
      return { tone: "muted", text: String(state) };
  }
}

export function ConnectionsPage({ client = api }: { readonly client?: ApiClient }) {
  const load = useCallback(
    async (signal: AbortSignal) => {
      const [items, total] = await Promise.all([
        listHealth(client, signal),
        // The count only words the empty state; without it the page claims nothing about drafts.
        countConnections(client, signal).catch(() => undefined),
      ]);
      return { items, total };
    },
    [client],
  );
  const { state, reload } = useLoad(load);

  return (
    <div className="diq-page">
      <h1 className="diq-page__title">{t("title")}</h1>
      {state.status === "loading" && <Skeleton label={t("loadingList")} />}
      {state.status === "failed" && <FailurePanel failure={state.failure} onRetry={reload} />}
      {state.status === "ready" && <Rows {...state.value} />}
    </div>
  );
}

function Rows({
  items,
  total,
}: {
  readonly items: readonly Health[];
  readonly total: number | undefined;
}) {
  if (items.length === 0) {
    const none = total === 0;
    return (
      <StatePanel title={none ? t("emptyTitle") : t("noneListedTitle")}>
        <p>{none ? t("emptyBody") : t("noneListedBody")}</p>
      </StatePanel>
    );
  }
  const hidden = total === undefined ? 0 : total - items.length;
  return (
    <>
      {hidden > 0 && <Banner tone="info">{t("unlisted", { n: hidden })}</Banner>}
      <Table
        caption={t("title")}
        rows={items}
        rowKey={(r) => r.id}
        columns={[
          {
            key: "name",
            header: t("colName"),
            rowHeader: true,
            cell: (r) => <Link to={directoryPath(r.id)}>{r.displayName}</Link>,
            title: (r) => r.displayName,
          },
          {
            key: "health",
            header: t("colHealth"),
            cell: (r) => {
              const c = healthChip(r.state);
              return <Chip tone={c.tone}>{c.text}</Chip>;
            },
          },
          {
            key: "sync",
            header: t("colLastSync"),
            mono: true,
            cell: (r) => (r.lastSyncAt === null ? t("neverSynced") : formatDateTime(r.lastSyncAt)),
          },
          {
            key: "dcs",
            header: t("colDcs"),
            mono: true,
            cell: (r) => t("dcCount", { reachable: r.dcReachable, total: r.dcTotal }),
          },
        ]}
      />
    </>
  );
}
