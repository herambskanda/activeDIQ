import { useCallback, useState } from "react";

import { formatDateTime } from "../../app/i18n";
import { Banner, Button, Checkbox, Skeleton, TextInput } from "../../ds/components";
import { AlertReductionBanner } from "./alert-banner";
import { useWorkflowApi } from "./api-context";
import { FailurePanel } from "./failure-panel";
import { t } from "./messages";
import { asWorkflowError, useAsync } from "./use-async";
import type { AlertSettings, AlertSettingsChange, WorkflowError } from "./types";

type Flag = keyof AlertSettingsChange;

/** True when the new choice tells fewer people than the saved one: the server then wants step-up (FR-40). */
const reduces = (saved: AlertSettingsChange, next: AlertSettingsChange): boolean =>
  (["alertsEnabled", "notifyAdmins", "emailEnabled"] as const).some((k) => saved[k] && !next[k]);

/**
 * The failed-change alert switches (M2d-F1 S6, FR-40). The server decides whether a save needs a
 * fresh authenticator code; the code field appears when it says so and the same save is retried.
 * It also shows the FR-40 14-day reduction banner above the form.
 */
export function AlertSettingsPage() {
  const api = useWorkflowApi();
  const load = useAsync(useCallback((s: AbortSignal) => api.getAlertSettings(s), [api]));
  return (
    <div className="diq-page">
      <header className="wf-head">
        <div>
          <h1 className="diq-page__title">{t("alertsPageTitle")}</h1>
          <p className="wf-sub">{t("alertsIntro")}</p>
        </div>
      </header>
      {load.state.status === "loading" && <Skeleton label={t("alertsLoading")} />}
      {load.state.status === "failed" && (
        <FailurePanel error={load.state.error} title={t("alertsError")} onRetry={load.reload} />
      )}
      {load.state.status === "ready" && <AlertReductionBanner settings={load.state.value} />}
      {load.state.status === "ready" && (
        <AlertSettingsForm key={JSON.stringify(load.state.value)} saved={load.state.value} />
      )}
    </div>
  );
}

function AlertSettingsForm({ saved: initial }: { readonly saved: AlertSettings }) {
  const api = useWorkflowApi();
  const [saved, setSaved] = useState(initial);
  const [draft, setDraft] = useState<AlertSettingsChange>({
    alertsEnabled: initial.alertsEnabled,
    notifyAdmins: initial.notifyAdmins,
    emailEnabled: initial.emailEnabled,
  });
  const [askCode, setAskCode] = useState(false);
  const [code, setCode] = useState("");
  const [codeError, setCodeError] = useState("");
  const [failure, setFailure] = useState<WorkflowError | null>(null);
  const [done, setDone] = useState(false);
  const [busy, setBusy] = useState(false);

  const dirty = (["alertsEnabled", "notifyAdmins", "emailEnabled"] as const).some(
    (k) => draft[k] !== saved[k],
  );
  const set = (k: Flag) => (v: boolean) => {
    setDraft({ ...draft, [k]: v });
    setDone(false);
    setAskCode(false);
    setCodeError("");
  };

  async function save(withCode: boolean) {
    if (withCode && !/^\d{6}$/.test(code.trim())) {
      setCodeError(t("codeInvalid"));
      return;
    }
    setBusy(true);
    setFailure(null);
    setCodeError("");
    try {
      if (withCode) await api.confirmStepUp(code.trim());
      const next = await api.setAlertSettings(draft);
      setSaved(next);
      setAskCode(false);
      setCode("");
      setDone(true);
    } catch (e) {
      const err = asWorkflowError(e);
      if (err.kind === "step_up_required") {
        setAskCode(true);
        setCode("");
      } else if (err.kind === "invalid_code") setCodeError(t("codeWrong"));
      else setFailure(err);
    } finally {
      setBusy(false);
    }
  }

  const needsCode = reduces(saved, draft);
  return (
    <section className="wf-card" aria-labelledby="wf-alerts-h">
      <h2 id="wf-alerts-h">{t("alertsTitle")}</h2>
      <form
        className="wf-gap"
        onSubmit={(e) => {
          e.preventDefault();
          void save(askCode);
        }}
      >
        <Checkbox
          label={t("alertsOn")}
          description={t("alertsOnHint")}
          checked={draft.alertsEnabled}
          onChange={set("alertsEnabled")}
        />
        <Checkbox
          label={t("alertsAdmins")}
          description={t("alertsAdminsHint")}
          checked={draft.notifyAdmins}
          onChange={set("notifyAdmins")}
        />
        <Checkbox
          label={t("alertsEmail")}
          description={t("alertsEmailHint")}
          checked={draft.emailEnabled}
          onChange={set("emailEnabled")}
        />
        <p className="diq-hint">
          {saved.lastChange === undefined
            ? t("alertsNever")
            : t("alertsLast", {
                by: saved.lastChange.actorDisplayName,
                at: formatDateTime(saved.lastChange.at),
              })}
        </p>
        {(askCode || needsCode) && (
          <p className="diq-hint" role="status">
            {t("alertsReduceHint")}
          </p>
        )}
        {askCode && (
          <TextInput
            label={t("codeLabel")}
            className="diq-mono"
            inputMode="numeric"
            pattern="[0-9]*"
            maxLength={6}
            autoComplete="one-time-code"
            autoFocus
            value={code}
            error={codeError === "" ? undefined : codeError}
            onChange={(e) => setCode(e.target.value)}
          />
        )}
        {failure !== null && (
          <Banner tone="crit" title={t("alertsError")}>
            {failure.detail}
            {failure.traceId !== undefined && (
              <span className="diq-mono"> {t("traceId", { id: failure.traceId })}</span>
            )}
          </Banner>
        )}
        {done && (
          <p className="diq-hint" role="status">
            {t("alertsSaved")}
          </p>
        )}
        <div className="wf-actions">
          <Button type="submit" variant="primary" loading={busy} disabled={!dirty}>
            {askCode ? t("alertsConfirm") : t("alertsSave")}
          </Button>
        </div>
      </form>
    </section>
  );
}
