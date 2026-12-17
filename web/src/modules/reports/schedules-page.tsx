import { type ReactNode, useCallback, useEffect, useMemo, useState } from "react";

import { api } from "../../api/client";
import { navigate, useLocation } from "../../app/location";
import {
  Banner,
  Button,
  Chip,
  DataGrid,
  type DataGridColumn,
  Link,
  SegmentedControl,
  SideSheet,
  Skeleton,
  StatePanel,
} from "../../ds/components";
import {
  type ApiClient,
  type Failure,
  failureOf,
  getSchedule,
  listSchedules,
  type Schedule,
} from "./api";
import { ReportsFrame } from "./frame";
import { t } from "./messages";
import { formatTime } from "./model";
import { mayDo, usePermissions } from "../../app/access";
import { PERM_MANAGE_ALL } from "./permissions";
import { type Verb, ScheduleActions } from "./schedule-actions";
import {
  attentionOf,
  deliveryReasonText,
  deliveryStateText,
  deliveryTone,
  recipientLabel,
  recurrenceText,
} from "./schedule-model";
import { useReportNames } from "./use-report-names";

type Show = "all" | "attention" | "paused";
const SHOWS: readonly Show[] = ["all", "attention", "paused"];

type ListState =
  | { readonly status: "loading" }
  | { readonly status: "failed"; readonly failure: Failure }
  | {
      readonly status: "ready";
      readonly items: readonly Schedule[];
      readonly next: string | null;
      readonly loadingMore: boolean;
    };

function useSchedules(client: ApiClient, owner: "me" | "any") {
  const [state, setState] = useState<ListState>({ status: "loading" });
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    const c = new AbortController();
    // A reload after a bulk action keeps the rows (and the result message above them) in place.
    setState((s) => (s.status === "ready" ? s : { status: "loading" }));
    listSchedules(client, { owner }, c.signal).then(
      (page) =>
        !c.signal.aborted &&
        setState({
          status: "ready",
          items: page.items,
          next: page.page.nextCursor,
          loadingMore: false,
        }),
      (e: unknown) => !c.signal.aborted && setState({ status: "failed", failure: failureOf(e) }),
    );
    return () => c.abort();
  }, [client, owner, attempt]);
  const loadMore = () => {
    if (state.status !== "ready" || state.next === null || state.loadingMore) return;
    const { items, next } = state;
    setState({ ...state, loadingMore: true });
    listSchedules(client, { owner, cursor: next }).then(
      (page) =>
        setState({
          status: "ready",
          items: [...items, ...page.items],
          next: page.page.nextCursor,
          loadingMore: false,
        }),
      (e: unknown) => setState({ status: "failed", failure: failureOf(e) }),
    );
  };
  return { state, reload: () => setAttempt((n) => n + 1), loadMore };
}

function StateChips({ s }: { readonly s: Schedule }) {
  const a = attentionOf(s);
  const failed = s.recipients.filter(
    (r) => r.delivery.state === "failed" || r.delivery.state === "given_up",
  ).length;
  return (
    <>
      <Chip tone={s.state === "active" ? "ok" : "muted"}>
        {s.state === "active" ? t("stateActive") : t("statePaused")}
      </Chip>{" "}
      {a === "failed" && <Chip tone="warn">{t("chipFailed", { n: failed })}</Chip>}
      {a === "paused-owner" && <Chip tone="crit">{t("chipPausedOwner")}</Chip>}
      {a === "nothing-to-send" && <Chip tone="muted">{t("chipNothing")}</Chip>}
    </>
  );
}

function pausedText(s: Schedule): string | null {
  if (s.state !== "paused") return null;
  switch (s.pausedReason) {
    case "owner_disabled":
      return t("pausedOwnerDisabled");
    case "owner_lost_permission":
      return t("pausedOwnerLostPermission");
    case "reassigned":
      return t("pausedReassigned");
    default:
      return t("pausedByUser");
  }
}

/** The server's "sent" means the run handed its mail over; each delivery says whether it went. */
const outcomeText = (o: string, recipients: Schedule["recipients"]) => {
  switch (o) {
    case "sent":
      if (recipients.every((r) => r.delivery.state === "sent")) return t("outcomeSent");
      return recipients.some((r) => r.delivery.state === "queued")
        ? t("outcomeQueued")
        : t("outcomeRan");
    case "nothing_to_send":
      return t("outcomeNothing");
    case "partly_failed":
      return t("outcomePartly");
    case "failed":
      return t("outcomeFailed");
    default:
      return o;
  }
};

/** One schedule: when, what happened last, and each recipient's own delivery state (E4, AC-36). */
function Detail({
  client,
  id,
  onClose,
  onChanged,
  mayManage,
}: {
  readonly client: ApiClient;
  readonly id: string;
  readonly onClose: () => void;
  readonly onChanged: () => void;
  readonly mayManage: boolean;
}) {
  const [state, setState] = useState<
    | { readonly status: "loading" }
    | { readonly status: "failed"; readonly failure: Failure }
    | { readonly status: "ready"; readonly s: Schedule }
  >({ status: "loading" });
  const [attempt, setAttempt] = useState(0);
  const [verb, setVerb] = useState<Verb | null>(null);
  const definitionId = state.status === "ready" ? state.s.definitionId : null;
  const names = useReportNames(client, definitionId === null ? [] : [definitionId]);
  useEffect(() => {
    const c = new AbortController();
    getSchedule(client, id, c.signal).then(
      (s) => !c.signal.aborted && setState({ status: "ready", s }),
      (e: unknown) => !c.signal.aborted && setState({ status: "failed", failure: failureOf(e) }),
    );
    return () => c.abort();
  }, [client, id, attempt]);

  let body: ReactNode;
  if (state.status === "loading") body = <Skeleton label={t("detailLoading")} rows={5} />;
  else if (state.status === "failed") {
    body = (
      <StatePanel
        tone={state.failure.kind === "not-found" ? "neutral" : "error"}
        title={state.failure.title}
        actions={
          state.failure.kind === "not-found" ? undefined : (
            <Button onClick={() => setAttempt((n) => n + 1)}>{t("schedulesRetry")}</Button>
          )
        }
      >
        <p>{state.failure.detail}</p>
      </StatePanel>
    );
  } else {
    const s = state.s;
    const paused = pausedText(s);
    const failed = s.recipients.filter(
      (r) => r.delivery.state === "failed" || r.delivery.state === "given_up",
    ).length;
    body = (
      <>
        {paused !== null && (
          <Banner tone={s.pausedReason === "by_user" ? "info" : "warn"} title={t("statePaused")}>
            <p>{paused}</p>
          </Banner>
        )}
        {s.lastRun?.outcome === "nothing_to_send" && (
          <Banner tone="info">
            <p>{t("nothingQueued")}</p>
          </Banner>
        )}
        {failed > 0 && (
          <Banner tone="warn">
            <p>{t("failedOthersSent", { failed, total: s.recipients.length })}</p>
          </Banner>
        )}
        <dl className="rp-strip">
          <div>
            <dt>{t("detailReport")}</dt>
            <dd>
              <Link
                to={`/reports/${encodeURIComponent(s.definitionId)}${s.presetId ? `?preset=${encodeURIComponent(s.presetId)}` : ""}`}
              >
                {names.get(s.definitionId) ?? t("detailOpenReport")}
              </Link>
            </dd>
          </div>
          <div>
            <dt>{t("detailWhen")}</dt>
            <dd>{recurrenceText(s.recurrence, s.timeZone)}</dd>
          </div>
          <div>
            <dt>{t("detailNext")}</dt>
            <dd>{s.nextRunAt ? formatTime(s.nextRunAt) : t("noNextRun")}</dd>
          </div>
          <div>
            <dt>{t("detailLast")}</dt>
            <dd>
              {s.lastRun
                ? t("lastRunLine", {
                    outcome: outcomeText(s.lastRun.outcome, s.recipients),
                    at: formatTime(s.lastRun.startedAt),
                  })
                : t("neverRan")}
            </dd>
          </div>
        </dl>
        {s.notifyOnlyIfData && <p className="diq-hint">{t("detailNotifyOnly")}</p>}
        <p className="diq-hint">{t("detailOwnerSees")}</p>
        <h3 className="rp-sheet__h">{t("detailRecipients")}</h3>
        <table className="rp-recipients">
          <caption className="diq-sr-only">{t("detailRecipientsCaption")}</caption>
          <thead>
            <tr>
              <th scope="col">{t("detailRecipient")}</th>
              <th scope="col">{t("detailDelivery")}</th>
            </tr>
          </thead>
          <tbody>
            {s.recipients.map((r, i) => (
              <tr key={`${recipientLabel(r)}${i}`}>
                <th scope="row">
                  {r.kind === "email" ? r.address : t("detailAccount", { id: r.accountId })}
                  {r.kind === "account" && r.asLink && ` (${t("detailAsLink")})`}
                  {r.kind === "email" && r.external && (
                    <>
                      {" "}
                      <Chip tone="warn">{t("detailExternal")}</Chip>
                    </>
                  )}
                </th>
                <td>
                  <Chip tone={deliveryTone(r.delivery.state)}>
                    {deliveryStateText(r.delivery.state)}
                  </Chip>
                  {r.delivery.updatedAt !== null && <> {formatTime(r.delivery.updatedAt)}</>}
                  {(r.delivery.state === "failed" || r.delivery.state === "given_up") && (
                    <p className="diq-hint">{deliveryReasonText(r.delivery.reason)}</p>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {mayManage && verb === null && (
          <p>
            {s.state === "active" ? (
              <Button onClick={() => setVerb("pause")}>{t("detailPause")}</Button>
            ) : (
              <Button onClick={() => setVerb("resume")}>{t("detailResume")}</Button>
            )}
          </p>
        )}
        {verb !== null && (
          <ScheduleActions
            client={client}
            verb={verb}
            schedules={[s]}
            onCancel={() => {
              setVerb(null);
              setAttempt((n) => n + 1);
            }}
            onDone={onChanged}
          />
        )}
      </>
    );
  }
  return (
    <SideSheet
      open
      onClose={onClose}
      width="wide"
      title={state.status === "ready" ? state.s.name : t("detailTitle")}
      description={state.status === "ready" ? <StateChips s={state.s} /> : undefined}
    >
      <div className="rp-sheet">{body}</div>
    </SideSheet>
  );
}

/**
 * The schedules list (`/reports/schedules`) and, over it, one schedule's detail
 * (`/reports/schedules/<id>`). The filter and owner are in the address. Bulk Pause and Resume name
 * how many change and how many are skipped, inline, before anything is sent.
 */
export function SchedulesPage({ client = api }: { readonly client?: ApiClient }) {
  const { pathname, search } = useLocation();
  const detailId = decodeURIComponent(pathname.split("/")[3] ?? "");
  const perms = usePermissions(client);
  const canAll = mayDo(perms, PERM_MANAGE_ALL) && perms.status === "known";
  const owner = canAll && search.get("owner") === "any" ? "any" : "me";
  const showParam = search.get("show");
  const show: Show = SHOWS.find((s) => s === showParam) ?? "all";
  const { state, reload, loadMore } = useSchedules(client, owner);
  const [selected, setSelected] = useState<ReadonlySet<string>>(new Set());
  const [bulk, setBulk] = useState<Verb | null>(null);

  const go = useCallback(
    (patch: { show?: Show; owner?: "me" | "any" }) => {
      const q = new URLSearchParams(search);
      if (patch.show !== undefined) {
        if (patch.show === "all") q.delete("show");
        else q.set("show", patch.show);
      }
      if (patch.owner !== undefined) {
        if (patch.owner === "me") q.delete("owner");
        else q.set("owner", patch.owner);
      }
      const s = q.toString();
      navigate(`/reports/schedules${s ? `?${s}` : ""}`);
    },
    [search],
  );
  const closeDetail = () =>
    navigate(`/reports/schedules${search.toString() ? `?${search.toString()}` : ""}`);

  const items = state.status === "ready" ? state.items : [];
  const visible = useMemo(
    () =>
      items.filter((s) =>
        show === "all"
          ? true
          : show === "paused"
            ? s.state === "paused"
            : attentionOf(s) !== null && attentionOf(s) !== "nothing-to-send",
      ),
    [items, show],
  );
  const chosen = visible.filter((s) => selected.has(s.id));
  const reportNames = useReportNames(
    client,
    items.map((s) => s.definitionId),
  );

  const columns: DataGridColumn<Schedule>[] = [
    {
      key: "name",
      header: t("colName"),
      width: 28,
      cell: (s) => (
        <Link
          to={`/reports/schedules/${encodeURIComponent(s.id)}${search.toString() ? `?${search.toString()}` : ""}`}
        >
          {s.name}
        </Link>
      ),
    },
    {
      key: "report",
      header: t("colReport"),
      width: 24,
      cell: (s) => reportNames.get(s.definitionId) ?? "—",
    },
    {
      key: "when",
      header: t("colWhen"),
      width: 30,
      cell: (s) => recurrenceText(s.recurrence, s.timeZone),
    },
    {
      key: "next",
      header: t("colNext"),
      width: 24,
      mono: true,
      cell: (s) => (s.nextRunAt ? formatTime(s.nextRunAt) : t("noNextRun")),
    },
    {
      key: "recipients",
      header: t("colRecipients"),
      width: 16,
      align: "end",
      mono: true,
      cell: (s) => String(s.recipients.length),
    },
    { key: "state", header: t("colState"), width: 30, cell: (s) => <StateChips s={s} /> },
  ];

  let body: ReactNode;
  if (state.status === "loading") body = <Skeleton label={t("schedulesLoading")} rows={8} />;
  else if (state.status === "failed") {
    const calm = state.failure.kind === "forbidden";
    body = (
      <StatePanel
        tone={calm ? "neutral" : "error"}
        title={state.failure.title}
        actions={
          calm ? undefined : (
            <Button variant="primary" onClick={reload}>
              {t("schedulesRetry")}
            </Button>
          )
        }
      >
        <p>{state.failure.detail}</p>
      </StatePanel>
    );
  } else if (items.length === 0) {
    body = (
      <StatePanel
        title={t("schedulesEmptyTitle")}
        actions={<Link to="/reports">{t("schedulesEmptyAction")}</Link>}
      >
        <p>{t("schedulesEmptyBody")}</p>
      </StatePanel>
    );
  } else if (visible.length === 0) {
    body = (
      <StatePanel
        title={t("schedulesNoMatchTitle")}
        actions={<Button onClick={() => go({ show: "all" })}>{t("filterAll")}</Button>}
      >
        <p>{t("schedulesNoMatchBody", { total: items.length })}</p>
      </StatePanel>
    );
  } else {
    body = (
      <>
        {chosen.length > 0 && (
          <div
            className="rp-bulk"
            role="group"
            aria-label={t("bulkSelected", { n: chosen.length })}
          >
            <span role="status">{t("bulkSelected", { n: chosen.length })}</span>
            <Button onClick={() => setBulk("pause")}>{t("bulkPause")}</Button>
            <Button onClick={() => setBulk("resume")}>{t("bulkResume")}</Button>
          </div>
        )}
        {bulk !== null && (
          <ScheduleActions
            client={client}
            verb={bulk}
            schedules={chosen}
            onCancel={() => {
              setBulk(null);
              setSelected(new Set());
            }}
            onDone={reload}
          />
        )}
        <DataGrid
          caption={t("schedulesGridCaption", { count: visible.length })}
          columns={columns}
          rows={visible}
          rowKey={(s) => s.id}
          selected={selected}
          onSelectedChange={(next) => {
            setSelected(next);
            setBulk(null);
          }}
          onRowActivate={(s) =>
            navigate(
              `/reports/schedules/${encodeURIComponent(s.id)}${search.toString() ? `?${search.toString()}` : ""}`,
            )
          }
          visibleRows={16}
        />
        {state.status === "ready" && state.next !== null && (
          <p>
            <Button loading={state.loadingMore} onClick={loadMore}>
              {t("schedulesLoadMore")}
            </Button>
          </p>
        )}
      </>
    );
  }

  return (
    <ReportsFrame
      client={client}
      title={t("schedulesTitle")}
      subtitle={t("schedulesSub")}
      crumbs={[{ label: t("schedulesCrumb") }]}
      tab="schedules"
    >
      <div className="rp-controls">
        <SegmentedControl
          label={t("schedulesFilter")}
          options={[
            { value: "all", label: t("filterAll") },
            { value: "attention", label: t("filterAttention") },
            { value: "paused", label: t("filterPaused") },
          ]}
          value={show}
          onChange={(v) => go({ show: SHOWS.find((s) => s === v) ?? "all" })}
        />
        {canAll && (
          <SegmentedControl
            label={t("schedulesOwner")}
            options={[
              { value: "me", label: t("ownerMine") },
              { value: "any", label: t("ownerAny") },
            ]}
            value={owner}
            onChange={(v) => go({ owner: v === "any" ? "any" : "me" })}
          />
        )}
      </div>
      {body}
      {detailId !== "" && (
        <Detail
          client={client}
          id={detailId}
          onClose={closeDetail}
          onChanged={reload}
          mayManage={perms.status !== "loading"}
        />
      )}
    </ReportsFrame>
  );
}
