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
  const label = detail.kind === "removed" ? "Deleted at" : "Changed at";
  return (
    <Section title="When">
      <dl className="rp-detail__kv">
        <Pair label={label}>
          {detail.kind === "removed" && detail.onOrBefore && "on or before "}
          <span className="diq-mono">
            {detail.kind === "removed"
              ? detailTimeText(detail.deletedAt)
              : detailTimeText(w.changedAt)}
          </span>{" "}
          <Chip tone="muted">{basisText(w.basis)}</Chip>
        </Pair>
        <Pair label="Observed at" mono>
          {detailTimeText(w.observedAt)}
        </Pair>
        <Pair label="Gap">{gapText(w.gapMinutes)}</Pair>
      </dl>
      {w.observationBased && (
        <p className="diq-hint">
          If more than one change happened between two observations, they appear here as one.
        </p>
      )}
    </Section>
  );
}

function Who({ detail }: { readonly detail: RowDetail }) {
  const a = detail.actor;
  return (
    <Section title="Who">
      {a.kind === "activediq" ? (
        <p>
          Changed by <strong>{a.principal}</strong> through activeDIQ{" "}
          <span className="diq-hint">
            (operation <span className="diq-mono">{a.operation}</span>)
          </span>
        </p>
      ) : (
        <p>
          Changed by: <strong>not recorded by AD</strong>. The directory does not hold who made this
          change.
        </p>
      )}
    </Section>
  );
}

function ObjectSection({ detail }: { readonly detail: RowDetail }) {
  const o = detail.object;
  const logon = detailTextValue(o.logonName, "", "Not read");
  return (
    <Section title={detail.kind === "removed" ? "Object (last seen by activeDIQ)" : "Object"}>
      <dl className="rp-detail__kv">
        <Pair label="Name">{o.name}</Pair>
        {logon !== "" && (
          <Pair label="Logon name" mono>
            {logon}
          </Pair>
        )}
        <Pair label="Domain">{o.domain}</Pair>
        <Pair label="OU path" mono>
          {detailTextValue(o.ouPath)}
        </Pair>
        <Pair label="DN" mono>
          {detailTextValue(o.dn)}
        </Pair>
      </dl>
    </Section>
  );
}

function Edited({ detail }: { readonly detail: Detail<"edited"> }) {
  return (
    <Section title={`Attributes changed (${formatCount(detail.attributes.length)})`}>
      {detail.attributes.length === 0 ? (
        <p>The history holds no attribute names for this change.</p>
      ) : (
        <Table
          caption="Attributes this change touched"
          columns={[
            { key: "name", header: "Attribute", rowHeader: true, mono: true, cell: (a) => a.name },
            {
              key: "at",
              header: "Changed at",
              mono: true,
              cell: (a) => detailTimeText(a.originAt),
            },
            { key: "v", header: "Version", mono: true, cell: (a) => detailIntegerText(a.version) },
          ]}
          rows={detail.attributes}
          rowKey={(a) => a.name}
        />
      )}
      {!detail.valuesRecorded && (
        <p className="diq-hint">
          Names only. Old and new values are not recorded (personal values are erasable; secrets are
          never kept).
        </p>
      )}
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
    <Section title="Members">
      <p className="rp-detail__counts">
        <span className="diq-mono">+{formatCount(detail.addedCount)}</span> added ·{" "}
        <span className="diq-mono">−{formatCount(detail.removedCount)}</span> removed
      </p>
      <div className="rp-detail__sides" role="group" aria-label="Which members to list">
        <Button
          aria-pressed={side === "added"}
          variant={side === "added" ? "primary" : "secondary"}
          onClick={() => onSide("added")}
        >
          Added
        </Button>
        <Button
          aria-pressed={side === "removed"}
          variant={side === "removed" ? "primary" : "secondary"}
          onClick={() => onSide("removed")}
        >
          Removed
        </Button>
      </div>
      {names.length === 0 ? (
        <p>
          {total - out === 0
            ? `No members were ${side} that you can see.`
            : `No ${side} members to list.`}
        </p>
      ) : (
        <ul className="rp-detail__names" aria-label={`Members ${side}`}>
          {names.map((n) => (
            <li key={n.objectGuid}>{n.name}</li>
          ))}
        </ul>
      )}
      <p className="diq-hint" role="status">
        Showing {formatCount(names.length)} of {formatCount(total - out)} {side} members in your
        scope.
        {out > 0 &&
          ` ${formatCount(out)} ${out === 1 ? "member is" : "members are"} outside your scope: counted, not named.`}
      </p>
      {moreFailed && <p role="alert">The next names could not be read. Try again.</p>}
      {more && (
        <Button loading={loadingMore} onClick={onMore}>
          Show {formatCount(Math.min(60, total - out - names.length))} more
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
        <Section title="What happened">
          <p>A password was changed or reset. No value is ever shown or kept.</p>
        </Section>
      )}
      {detail.kind === "permissions" && (
        <Section title="What happened">
          <p>
            The permissions on this object changed. Metadata cannot tell an admin edit from
            inheritance or SDProp propagation, and no security descriptor was read.
          </p>
        </Section>
      )}
      {detail.kind === "removed" && (
        <Section title="Restore status">
          <dl className="rp-detail__kv">
            <Pair label="State">Removed (restore status unknown)</Pair>
            <Pair label="Restorable until">Unknown</Pair>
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
        Copy link to this change
      </Button>
      <span role="status">
        {done === "copied" && "Copied."}
        {done === "failed" && "Could not copy. Select the link and copy it yourself."}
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
      title={gone ? "This change is not available" : failure.title}
      actions={
        gone || failure.kind === "forbidden" ? undefined : (
          <Button variant="primary" onClick={onRetry}>
            Retry
          </Button>
        )
      }
    >
      <p>
        {gone
          ? "The object is outside your scope or is not a row of this result. Nothing is shown rather than a partial guess."
          : failure.detail}
      </p>
      {failure.traceId !== undefined && (
        <p>
          Trace ID <span className="diq-mono">{failure.traceId}</span>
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
    state.status === "ready" ? state.detail.object.name : (rowName ?? "Loading the change");
  return (
    <DetailDock
      title={title}
      description={rowKind}
      onClose={onClose}
      onPrev={onPrev}
      onNext={onNext}
      position={position}
      positionLabel={(i, n) => `row ${formatCount(i)} of ${formatCount(n)}`}
      footer={<CopyLink path={linkPath} />}
    >
      {state.status === "loading" && <Skeleton label="Loading the change" rows={6} />}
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
