import { useCallback, useState } from "react";

import "./connections.css";
import { api } from "../../api/client";
import { formatDateTime } from "../../app/i18n";
import { Button, Card, Chip, PageHeader, Skeleton } from "../../ds/components";
import {
  type ApiClient,
  type Connection,
  getConnection,
  type Health,
  listHealth,
  PERM_ENROL,
} from "./api";
import { dcText, healthChip, kindText, transportText } from "./connections-page";
import { DraftSetup } from "./draft-setup";
import { FailurePanel } from "./failure-panel";
import { t } from "./messages";
import { DIRECTORIES_PATH } from "./paths";
import { TokenPanel } from "./token-panel";
import { useLoad, usePermissions } from "./use-load";

export function stateChip(state: Connection["state"]) {
  switch (state) {
    case "draft":
      return <Chip tone="muted">{t("stateDraft")}</Chip>;
    case "verifying":
      return <Chip tone="muted">{t("stateVerifying")}</Chip>;
    case "active":
      return <Chip tone="ok">{t("stateActive")}</Chip>;
    case "suspended":
      return <Chip tone="warn">{t("stateSuspended")}</Chip>;
    default:
      return <Chip tone="muted">{String(state)}</Chip>;
  }
}

export function ConnectionDetail({
  id,
  client = api,
}: {
  readonly id: string;
  readonly client?: ApiClient;
}) {
  const load = useCallback(
    async (signal: AbortSignal) => {
      const connection = await getConnection(client, id, signal);
      let health: Health | undefined;
      if (connection.state === "active" || connection.state === "suspended") {
        // Health is an extra reading: the connection still shows when it cannot be read.
        const rows = await listHealth(client, signal).catch(() => []);
        health = rows.find((r) => r.id === connection.id);
      }
      return { connection, health };
    },
    [client, id],
  );
  const { state, reload, replace } = useLoad(load);
  const held = usePermissions(client);
  const [issuing, setIssuing] = useState(false);
  const closeToken = useCallback(() => setIssuing(false), []);

  return (
    <div className="diq-page cn-page">
      <PageHeader
        title={state.status === "ready" ? state.value.connection.displayName : t("title")}
        {...(state.status === "ready" ? { subtitle: kindText(state.value.connection.kind) } : {})}
        breadcrumb={{
          label: t("breadcrumb"),
          items: [
            { label: t("crumbSettings") },
            { label: t("title"), to: DIRECTORIES_PATH },
            ...(state.status === "ready" ? [{ label: state.value.connection.displayName }] : []),
          ],
        }}
        {...(state.status === "ready" && held.has(PERM_ENROL)
          ? { actions: <Button onClick={() => setIssuing(true)}>{t("tokenOpen")}</Button> }
          : {})}
      />
      {state.status === "loading" && <Skeleton label={t("loadingOne")} />}
      {state.status === "failed" && <FailurePanel failure={state.failure} onRetry={reload} />}
      {state.status === "ready" && (
        <>
          <Facts {...state.value} />
          {issuing && <TokenPanel client={client} connectionId={id} onClose={closeToken} />}
          {state.value.connection.state === "draft" && (
            <DraftSetup
              client={client}
              connection={state.value.connection}
              held={held}
              onChanged={(connection) => {
                replace({ connection, health: undefined });
                // Activation queues the first sync; read the directory's health for it.
                if (connection.state !== "draft") reload();
              }}
            />
          )}
        </>
      )}
    </div>
  );
}

/**
 * A long identifier, kept reachable but quiet: the first eight characters, muted, with the whole
 * value in a tooltip and for a screen reader.
 */
function ShortId({ value }: { readonly value: string }) {
  const short = value.length > 8 ? `${value.slice(0, 8)}…` : value;
  return (
    <span className="diq-mono cn-shortid" title={value}>
      <span aria-hidden="true">{short}</span>
      <span className="diq-sr-only">{value}</span>
    </span>
  );
}

function Facts({
  connection: c,
  health,
}: {
  readonly connection: Connection;
  readonly health: Health | undefined;
}) {
  const chip = health === undefined ? undefined : healthChip(health.state);
  return (
    <div className="cn-cards">
      <Card title={t("factsCard")}>
        <dl className="cn-facts">
          <dt>{t("factState")}</dt>
          <dd>{stateChip(c.state)}</dd>
          <dt>{t("factKind")}</dt>
          <dd>{kindText(c.kind)}</dd>
          {c.transport !== undefined && (
            <>
              <dt>{t("factTransport")}</dt>
              <dd>{transportText(c.transport)}</dd>
            </>
          )}
          <dt>{t("factIdentity")}</dt>
          <dd>
            {c.directoryIdentity === null || c.directoryIdentity === undefined ? (
              t("identityUnread")
            ) : (
              <ShortId value={c.directoryIdentity} />
            )}
          </dd>
          <dt>{t("factCredential")}</dt>
          <dd>
            <ShortId value={c.credentialId} />
          </dd>
          <dt>{t("factVerified")}</dt>
          <dd className="diq-mono">
            {c.verifiedAt === null ? t("neverVerified") : formatDateTime(c.verifiedAt)}
          </dd>
          <dt>{t("factCreated")}</dt>
          <dd className="diq-mono">{formatDateTime(c.createdAt)}</dd>
        </dl>
      </Card>
      {health !== undefined && chip !== undefined && (
        <Card title={t("syncCard")}>
          <dl className="cn-facts">
            {/* A suspended connection's health only repeats its state. */}
            {health.state !== "suspended" && (
              <>
                <dt>{t("colHealth")}</dt>
                <dd>
                  <Chip tone={chip.tone}>{chip.text}</Chip>
                </dd>
              </>
            )}
            <dt>{t("colLastSync")}</dt>
            <dd className="diq-mono">
              {health.lastSyncAt === null ? t("neverSynced") : formatDateTime(health.lastSyncAt)}
            </dd>
            <dt>{t("colDcs")}</dt>
            <dd className="diq-mono">{dcText(health)}</dd>
          </dl>
        </Card>
      )}
    </div>
  );
}
