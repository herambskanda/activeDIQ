import { type ReactNode, useCallback, useState } from "react";

import "./connections.css";
import { api } from "../../api/client";
import { formatDateTime } from "../../app/i18n";
import {
  Banner,
  Button,
  Chip,
  type ChipTone,
  Link,
  Skeleton,
  StatePanel,
  Table,
} from "../../ds/components";
import { AddConnectionSheet } from "./add-connection-sheet";
import {
  type ApiClient,
  type Health,
  type Listed,
  listConnections,
  listHealth,
  PERM_MANAGE,
} from "./api";
import { FailurePanel } from "./failure-panel";
import { t } from "./messages";
import { directoryPath } from "./paths";
import { useLoad, usePermissions } from "./use-load";

/** A total of zero means the server holds no controller for the directory, not that none answers. */
export function dcText({ dcReachable, dcTotal }: Health): string {
  return dcTotal === 0
    ? t("dcNotReported")
    : t("dcCount", { reachable: dcReachable, total: dcTotal });
}

export function healthChip(state: Health["state"]): { tone: ChipTone; text: string } {
  switch (state) {
    case "synced":
      return { tone: "ok", text: t("healthSynced") };
    case "lagging":
      return { tone: "warn", text: t("healthLagging") };
    case "dc_unreachable":
      return { tone: "crit", text: t("healthUnreachable") };
    case "suspended":
      return { tone: "warn", text: t("healthSuspended") };
    default:
      return { tone: "muted", text: String(state) };
  }
}

/** A listed connection; health is absent while it is still being set up. */
type Row = {
  readonly id: string;
  readonly displayName: string;
  readonly chip: { tone: ChipTone; text: string };
  readonly health?: Health;
};

// In-service connections show their health; draft and verifying ones show their lifecycle state.
function rowsOf(health: readonly Health[], listed: readonly Listed[]): Row[] {
  const inService = new Set(health.map((h) => h.id));
  const setups = listed.flatMap((c): Row[] => {
    if (inService.has(c.id) || (c.state !== "draft" && c.state !== "verifying")) return [];
    const chip: Row["chip"] =
      c.state === "draft"
        ? { tone: "muted", text: t("listDraft") }
        : { tone: "warn", text: t("stateVerifying") };
    return [{ id: c.id, displayName: c.displayName, chip }];
  });
  const served = health.map((h): Row => ({
    id: h.id,
    displayName: h.displayName,
    chip: healthChip(h.state),
    health: h,
  }));
  return [...served, ...setups].sort((a, b) => a.displayName.localeCompare(b.displayName));
}

export function ConnectionsPage({ client = api }: { readonly client?: ApiClient }) {
  const load = useCallback(
    async (signal: AbortSignal) => {
      const [health, listed] = await Promise.all([
        listHealth(client, signal),
        listConnections(client, signal),
      ]);
      return { items: rowsOf(health, listed), total: listed.length };
    },
    [client],
  );
  const { state, reload } = useLoad(load);
  const mayAdd = usePermissions(client).has(PERM_MANAGE);
  const [adding, setAdding] = useState(false);
  const add = mayAdd ? (
    <Button variant="primary" onClick={() => setAdding(true)}>
      {t("add")}
    </Button>
  ) : undefined;

  return (
    <div className="diq-page cn-page">
      <header className="cn-head">
        <h1 className="diq-page__title">{t("title")}</h1>
        {state.status === "ready" && state.value.items.length > 0 && add}
      </header>
      {state.status === "loading" && <Skeleton label={t("loadingList")} />}
      {state.status === "failed" && <FailurePanel failure={state.failure} onRetry={reload} />}
      {state.status === "ready" && <Rows {...state.value} add={add} />}
      {adding && <AddConnectionSheet client={client} onClose={() => setAdding(false)} />}
    </div>
  );
}

function Rows({
  items,
  total,
  add,
}: {
  readonly items: readonly Row[];
  readonly total: number;
  readonly add: ReactNode;
}) {
  if (items.length === 0) {
    const none = total === 0;
    return (
      <StatePanel title={none ? t("emptyTitle") : t("noneListedTitle")} actions={add}>
        <p>{none ? t("emptyBody") : t("noneListedBody")}</p>
      </StatePanel>
    );
  }
  const hidden = total - items.length;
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
            key: "state",
            header: t("colHealth"),
            cell: (r) => <Chip tone={r.chip.tone}>{r.chip.text}</Chip>,
          },
          {
            key: "sync",
            header: t("colLastSync"),
            mono: true,
            cell: (r) =>
              r.health?.lastSyncAt ? formatDateTime(r.health.lastSyncAt) : t("neverSynced"),
          },
          {
            key: "dcs",
            header: t("colDcs"),
            mono: true,
            cell: (r) => (r.health ? dcText(r.health) : t("noDcCount")),
          },
        ]}
      />
    </>
  );
}
