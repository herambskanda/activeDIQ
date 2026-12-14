import { type ReactNode, useState } from "react";

import { Button, Chip, DetailDock, Skeleton, StatePanel, Table } from "../../ds/components";
import type { ApiClient, Failure, RowDetail } from "./api";
import {
  basisText,
  detailIntegerText,
  detailTextValue,
  detailTimeText,
  formatCount,
  gapText,
  restoreReasonText,
} from "./model";
import { t } from "./messages";
import { type Side, useRowDetail } from "./use-row-detail";

type Detail<K extends RowDetail["kind"]> = Extract<RowDetail, { kind: K }>;

const Section = ({ title, children }: { readonly title: string; readonly children: ReactNode }) => (
  <section className="rp-detail__sec">
    <h3 className="rp-detail__h">{title}</h3>
    {children}
  </section>
);

const Pair = ({
  label,
  mono,
  children,
}: {
  readonly label: string;
  readonly mono?: boolean;
  readonly children: ReactNode;
}) => (
  <>
    <dt>{label}</dt>
    <dd className={mono ? "diq-mono" : undefined}>{children}</dd>
  </>
);

function When({ detail }: { readonly detail: RowDetail }) {
  const w = detail.when;
  const label = detail.kind === "removed" ? t("deletedAt") : t("changedAt");
  return (
    <Section title={t("secWhen")}>
      <dl className="rp-detail__kv">
        <Pair label={label}>
          {detail.kind === "removed" && detail.onOrBefore && t("onOrBefore")}
          <span className="diq-mono">
            {detail.kind === "removed"
              ? detailTimeText(detail.deletedAt)
              : detailTimeText(w.changedAt)}
          </span>{" "}
          <Chip tone="muted">{basisText(w.basis)}</Chip>
        </Pair>
        <Pair label={t("observedAt")} mono>
          {detailTimeText(w.observedAt)}
        </Pair>
        <Pair label={t("gap")}>{gapText(w.gapMinutes)}</Pair>
      </dl>
      {w.observationBased && <p className="diq-hint">{t("mergedChanges")}</p>}
    </Section>
  );
}

function Who({ detail }: { readonly detail: RowDetail }) {
  const a = detail.actor;
  return (
    <Section title={t("secWho")}>
      {a.kind === "activediq" ? (
        <p>
          {t("changedByBefore")}
          <strong>{a.principal}</strong>
          {t("changedByAfter")}
          <span className="diq-hint">
            {t("operationPrefix")}
            <span className="diq-mono">{a.operation}</span>
            {t("operationSuffix")}
          </span>
        </p>
      ) : (
        <p>
          {t("changedByUnrecordedBefore")}
          <strong>{t("changedByUnrecordedStrong")}</strong>
          {t("changedByUnrecordedAfter")}
        </p>
      )}
    </Section>
  );
}

function ObjectSection({ detail }: { readonly detail: RowDetail }) {
  const o = detail.object;
  const logon = detailTextValue(o.logonName, "");
  return (
    <Section title={detail.kind === "removed" ? t("secObjectRemoved") : t("secObject")}>
      <dl className="rp-detail__kv">
        <Pair label={t("fieldName")}>{o.name}</Pair>
        {logon !== "" && (
          <Pair label={t("fieldLogonName")} mono>
            {logon}
          </Pair>
        )}
        <Pair label={t("fieldDomain")}>{o.domain || t("unknown")}</Pair>
        <Pair label={t("fieldOuPath")} mono>
          {detailTextValue(o.ouPath)}
        </Pair>
        <Pair label={t("fieldDn")} mono>
          {detailTextValue(o.dn)}
        </Pair>
      </dl>
    </Section>
  );
}

function Edited({ detail }: { readonly detail: Detail<"edited"> }) {
  return (
    <Section title={t("secAttributes", { count: detail.attributes.length })}>
      {detail.attributes.length === 0 ? (
        <p>{t("noAttributeNames")}</p>
      ) : (
        <Table
          caption={t("attributesCaption")}
          columns={[
            {
              key: "name",
              header: t("colAttribute"),
              rowHeader: true,
              mono: true,
              cell: (a) => a.name,
            },
            {
              key: "at",
              header: t("changedAt"),
              mono: true,
              cell: (a) => detailTimeText(a.originAt),
            },
            {
              key: "v",
              header: t("colVersion"),
              mono: true,
              cell: (a) => detailIntegerText(a.version),
            },
          ]}
          rows={detail.attributes}
          rowKey={(a) => a.name}
        />
      )}
      {!detail.valuesRecorded && <p className="diq-hint">{t("namesOnly")}</p>}
    </Section>
  );
}

function Membership({
  detail,
  names,
  more,
  loadingMore,
  moreFailed,
  side,
  onSide,
  onMore,
}: {
  readonly detail: Detail<"membership">;
  readonly names: readonly { readonly objectGuid: string; readonly name: string }[];
  readonly more: boolean;
  readonly loadingMore: boolean;
  readonly moreFailed: boolean;
  readonly side: Side;
  readonly onSide: (s: Side) => void;
  readonly onMore: () => void;
}) {
  const out = side === "added" ? detail.addedOutOfScope : detail.removedOutOfScope;
  const total = side === "added" ? detail.addedCount : detail.removedCount;
  return (
    <Section title={t("secMembers")}>
      <p className="rp-detail__counts">
        <span className="diq-mono">+{formatCount(detail.addedCount)}</span> {t("sideAddedLower")} ·{" "}
        <span className="diq-mono">−{formatCount(detail.removedCount)}</span>{" "}
        {t("sideRemovedLower")}
      </p>
      <div className="rp-detail__sides" role="group" aria-label={t("whichMembers")}>
        <Button
          aria-pressed={side === "added"}
          variant={side === "added" ? "primary" : "secondary"}
          onClick={() => onSide("added")}
        >
          {t("sideAdded")}
        </Button>
        <Button
          aria-pressed={side === "removed"}
          variant={side === "removed" ? "primary" : "secondary"}
          onClick={() => onSide("removed")}
        >
          {t("sideRemoved")}
        </Button>
      </div>
      {names.length === 0 ? (
        <p>
          {total - out === 0 ? t("noMembersVisible", { side }) : t("noMembersToList", { side })}
        </p>
      ) : (
        <ul className="rp-detail__names" aria-label={t("membersListLabel", { side })}>
          {names.map((n) => (
            <li key={n.objectGuid}>{n.name}</li>
          ))}
        </ul>
      )}
      <p className="diq-hint" role="status">
        {t("membersShowing", { side, shown: names.length, total: total - out })}
        {out > 0 && ` ${t("membersOutOfScope", { count: out })}`}
      </p>
      {moreFailed && <p role="alert">{t("membersMoreFailed")}</p>}
      {more && (
        <Button loading={loadingMore} onClick={onMore}>
          {t("showMore", { count: Math.min(60, total - out - names.length) })}
        </Button>
      )}
    </Section>
  );
}

function Body({
  detail,
  side,
  onSide,
  state,
  loadMore,
}: {
  readonly detail: RowDetail;
  readonly side: Side;
  readonly onSide: (s: Side) => void;
  readonly state: Extract<ReturnType<typeof useRowDetail>["state"], { status: "ready" }>;
  readonly loadMore: () => void;
}) {
  return (
    <>
      <When detail={detail} />
      {detail.kind === "edited" && <Edited detail={detail} />}
      {detail.kind === "membership" && (
        <Membership
          detail={detail}
          names={state.names}
          more={state.more}
          loadingMore={state.loadingMore}
          moreFailed={state.moreFailed}
          side={side}
          onSide={onSide}
          onMore={loadMore}
        />
      )}
      {detail.kind === "credential" && (
        <Section title={t("secWhatHappened")}>
          <p>{t("credentialHappened")}</p>
        </Section>
      )}
      {detail.kind === "permissions" && (
        <Section title={t("secWhatHappened")}>
          <p>{t("permissionsHappened")}</p>
        </Section>
      )}
      {detail.kind === "removed" && (
        <Section title={t("secRestore")}>
          <dl className="rp-detail__kv">
            <Pair label={t("restoreState")}>{t("restoreStateValue")}</Pair>
            <Pair label={t("restorableUntil")}>{t("unknown")}</Pair>
          </dl>
          <p className="diq-hint">{restoreReasonText(detail.restoreUnknownReason)}</p>
        </Section>
      )}
      <Who detail={detail} />
      <ObjectSection detail={detail} />
    </>
  );
}

function CopyLink({ path }: { readonly path: string }) {
  const [done, setDone] = useState<"idle" | "copied" | "failed">("idle");
  return (
    <div className="rp-detail__foot">
      <span className="diq-mono">{path}</span>
      <Button
        onClick={() => {
          navigator.clipboard.writeText(new URL(path, window.location.origin).toString()).then(
            () => setDone("copied"),
            () => setDone("failed"),
          );
        }}
      >
        {t("copyLink")}
      </Button>
      <span role="status">
        {done === "copied" && t("copied")}
        {done === "failed" && t("copyLinkFailed")}
      </span>
    </div>
  );
}

export interface RowDetailPaneProps {
  readonly client: ApiClient;
  readonly runId: string;
  readonly rowKey: string;
  /** The grid row's own name and kind, shown while the detail loads and when it fails. */
  readonly rowName: string | undefined;
  readonly rowKind: string | undefined;
  readonly position: { readonly index: number; readonly total: number } | undefined;
  readonly linkPath: string;
  readonly onClose: () => void;
  readonly onPrev: (() => void) | undefined;
  readonly onNext: (() => void) | undefined;
}

function Problem({
  failure,
  onRetry,
}: {
  readonly failure: Failure;
  readonly onRetry: () => void;
}) {
  const gone = failure.kind === "not-found";
  return (
    <StatePanel
      tone={gone ? "neutral" : "error"}
      title={gone ? t("changeGone") : failure.title}
      actions={
        gone || failure.kind === "forbidden" ? undefined : (
          <Button variant="primary" onClick={onRetry}>
            {t("retry")}
          </Button>
        )
      }
    >
      <p>{gone ? t("changeGoneBody") : failure.detail}</p>
      {failure.traceId !== undefined && (
        <p>
          {t("traceIdLabel")}
          <span className="diq-mono">{failure.traceId}</span>
        </p>
      )}
    </StatePanel>
  );
}

/**
 * The docked detail of one change-history row (design reports-2-second-slice §2). It reads the
 * per-row detail endpoint by rowKey and shows exactly what it returns: names, never values.
 */
export function RowDetailPane(props: RowDetailPaneProps) {
  const { client, runId, rowKey, rowName, rowKind, position, linkPath, onClose, onPrev, onNext } =
    props;
  const [chosen, setChosen] = useState<{ readonly rowKey: string; readonly side: Side }>({
    rowKey,
    side: "added",
  });
  const side = chosen.rowKey === rowKey ? chosen.side : "added";
  const { state, loadMore, retry } = useRowDetail(client, runId, rowKey, side);
  const title =
    state.status === "ready" ? state.detail.object.name : (rowName ?? t("loadingChange"));
  return (
    <DetailDock
      title={title}
      description={rowKind}
      onClose={onClose}
      onPrev={onPrev}
      onNext={onNext}
      position={position}
      positionLabel={(i, n) => t("rowPosition", { index: i, total: n })}
      footer={<CopyLink path={linkPath} />}
    >
      {state.status === "loading" && <Skeleton label={t("loadingChange")} rows={6} />}
      {state.status === "failed" && <Problem failure={state.failure} onRetry={retry} />}
      {state.status === "ready" && (
        <Body
          detail={state.detail}
          side={side}
          onSide={(s) => setChosen({ rowKey, side: s })}
          state={state}
          loadMore={loadMore}
        />
      )}
    </DetailDock>
  );
}
