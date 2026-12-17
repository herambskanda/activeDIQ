import { useId, useState } from "react";

import { Button, Icon, Link, Toast, ToastRegion } from "../../ds/components";
import { type ApiClient, type Definition, failureOf, type Run, undoScheduleOperation } from "./api";
import { ExportControl } from "./export-control";
import { t } from "./messages";
import type { View } from "./model";
import { mayDo, usePermissions } from "../../app/access";
import { PERM_EXPORT, PERM_SCHEDULE } from "./permissions";
import { type SavedSchedule, ScheduleSheet } from "./schedule-sheet";
import { useShortcut } from "./shortcut";
import { formatTime } from "./model";

type Notice =
  | { readonly kind: "saved"; readonly text: string; readonly operationId: string | null }
  | { readonly kind: "info"; readonly text: string };

/**
 * Export (E) and Schedule (S) for the run on screen. Both are offered only on a finished run with rows,
 * and only to a role that holds the permission (display only; the API decides). A role without them
 * sees the buttons disabled with the reason underneath, never a live-looking button that does nothing.
 */
export function ReportActions({
  client,
  definition,
  run,
  view,
}: {
  readonly client: ApiClient;
  readonly definition: Definition;
  readonly run: Run;
  readonly view: View;
}) {
  const perms = usePermissions(client);
  const [sheet, setSheet] = useState(false);
  const [notice, setNotice] = useState<Notice | null>(null);
  const noteId = useId();

  const ready = run.state === "succeeded" && (run.rowCount ?? 0) > 0 && !run.emptyReason;
  const canExport = mayDo(perms, PERM_EXPORT);
  const canSchedule = mayDo(perms, PERM_SCHEDULE);
  useShortcut("s", ready && canSchedule, () => setSheet(true));

  if (!ready || perms.status === "loading") return null;

  const missing =
    !canExport && !canSchedule
      ? "noExportNoSchedule"
      : !canExport
        ? "noExport"
        : !canSchedule
          ? "noSchedule"
          : null;

  const saved = (s: SavedSchedule, name: string) => {
    setSheet(false);
    const next = s.schedule?.nextRunAt;
    setNotice({
      kind: "saved",
      operationId: s.operationId,
      text: next ? t("schSaved", { name, next: formatTime(next) }) : t("schSavedNoNext", { name }),
    });
  };
  const undo = (operationId: string) => {
    undoScheduleOperation(client, operationId).then(
      () => setNotice({ kind: "info", text: t("schUndone") }),
      (e: unknown) =>
        setNotice({ kind: "info", text: t("schUndoFailed", { detail: failureOf(e).detail }) }),
    );
  };

  return (
    <div className="rp-actions" role="group" aria-label={t("actionsLabel")}>
      {canExport ? (
        <ExportControl client={client} definition={definition} run={run} />
      ) : (
        <Button disabled aria-describedby={noteId}>
          {t("exportButton")}
        </Button>
      )}
      {canSchedule ? (
        <Button aria-keyshortcuts="S" onClick={() => setSheet(true)}>
          <Icon name="clock" />
          {t("scheduleButton")}
        </Button>
      ) : (
        <Button disabled aria-describedby={noteId}>
          <Icon name="clock" />
          {t("scheduleButton")}
        </Button>
      )}
      <Link to="/reports/schedules">{t("schedulesLink")}</Link>
      {missing !== null && (
        <p id={noteId} role="note" className="diq-hint">
          {t(missing)}
        </p>
      )}
      {canSchedule && (
        <ScheduleSheet
          client={client}
          definition={definition}
          view={view}
          open={sheet}
          onClose={() => setSheet(false)}
          onSaved={saved}
        />
      )}
      <ToastRegion>
        {notice !== null && (
          <Toast
            tone="ok"
            onDismiss={() => setNotice(null)}
            {...(notice.kind === "saved" && notice.operationId !== null
              ? {
                  action: {
                    label: t("schUndo"),
                    onAction: () => undo(notice.operationId as string),
                  },
                }
              : {})}
          >
            {notice.text}
            {notice.kind === "saved" && (
              <>
                {" "}
                <Link to="/reports/schedules">{t("schViewList")}</Link>
              </>
            )}
          </Toast>
        )}
      </ToastRegion>
    </div>
  );
}
