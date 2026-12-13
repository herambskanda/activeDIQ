import { useState } from "react";

import { Banner, Button, Checkbox, TextInput } from "../../ds/components";
import { ApiError } from "../../api/client";
import { reverifyStepUp } from "../../app/access";
import {
  type ApiClient,
  failureOf,
  pauseSchedule,
  problemCode,
  resumeSchedule,
  type Schedule,
} from "./api";
import { t } from "./messages";
import { externalRecipients } from "./schedule-model";

export type Verb = "pause" | "resume";

interface Outcome {
  readonly schedule: Schedule;
  readonly result: "done" | "held" | { readonly failed: string };
}

const reasonOf = (e: unknown): string => {
  const f = failureOf(e);
  const code = e instanceof ApiError ? problemCode(e.problem) : undefined;
  if (code === "not_owner") return t("detailNotOwnerResume");
  return f.detail;
};

/**
 * Pause or Resume for the schedules named, as one inline confirmation (no modal): how many will change,
 * how many are skipped because they already are in that state, and, for a resume, every external
 * address that will receive data again, confirmed in the same step (R5). The server's answer per
 * schedule is shown, so a bulk action says exactly which ones did not change and why.
 */
export function ScheduleActions({
  client,
  verb,
  schedules,
  onDone,
  onCancel,
}: {
  readonly client: ApiClient;
  readonly verb: Verb;
  readonly schedules: readonly Schedule[];
  /** Called once the work has ended, so the list reloads. */
  readonly onDone: () => void;
  readonly onCancel: () => void;
}) {
  const targets = schedules.filter((s) =>
    verb === "pause" ? s.state === "active" : s.state === "paused",
  );
  const skipped = schedules.length - targets.length;
  const external = [...new Set(targets.flatMap(externalRecipients))].sort();
  const [confirmed, setConfirmed] = useState(false);
  const [needCode, setNeedCode] = useState(false);
  const [code, setCode] = useState("");
  const [working, setWorking] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [outcomes, setOutcomes] = useState<readonly Outcome[] | null>(null);

  if (targets.length === 0 && outcomes === null) {
    return (
      <Banner tone="info" actions={<Button onClick={onCancel}>{t("bulkCancel")}</Button>}>
        <p>
          {t("bulkNothingToDo", {
            total: schedules.length,
            verb: verb === "pause" ? t("verbPaused") : t("verbResumed"),
          })}
        </p>
      </Banner>
    );
  }

  const run = async () => {
    if (verb === "resume" && external.length > 0 && !confirmed) {
      setError(t("schConfirmExternal"));
      return;
    }
    setError(null);
    setWorking(true);
    try {
      if (needCode) await reverifyStepUp(client, code.trim());
    } catch (e) {
      setWorking(false);
      setError(reasonOf(e));
      return;
    }
    const done: Outcome[] = [];
    let stepUp = false;
    for (const s of targets) {
      try {
        const how =
          verb === "pause"
            ? await pauseSchedule(client, s.id)
            : await resumeSchedule(client, s.id, externalRecipients(s));
        done.push({ schedule: s, result: how });
      } catch (e) {
        if (failureOf(e).kind === "step-up") stepUp = true;
        done.push({ schedule: s, result: { failed: reasonOf(e) } });
      }
    }
    setWorking(false);
    if (stepUp && done.every((o) => typeof o.result !== "string")) {
      // Nothing went through: ask for the code and let the admin go again.
      setNeedCode(true);
      setError(t("bulkStepUpNeeded"));
      return;
    }
    setOutcomes(done);
    onDone();
  };

  if (outcomes !== null) {
    const ok = outcomes.filter((o) => o.result === "done").length;
    const held = outcomes.filter((o) => o.result === "held").length;
    const failed = outcomes.flatMap((o) =>
      typeof o.result === "object" ? [{ s: o.schedule, why: o.result.failed }] : [],
    );
    return (
      <Banner
        tone={failed.length > 0 ? "warn" : "info"}
        actions={<Button onClick={onCancel}>{t("bulkCancel")}</Button>}
      >
        <p role="status">
          {t("bulkDone", {
            done: ok,
            verb: verb === "pause" ? t("verbPaused") : t("verbResumed"),
            failed: failed.length,
          })}
          {held > 0 && ` ${t("bulkHeld", { n: held })}`}
        </p>
        {failed.length > 0 && (
          <ul>
            {failed.map((f) => (
              <li key={f.s.id}>{t("bulkFailedOne", { name: f.s.name, why: f.why })}</li>
            ))}
          </ul>
        )}
      </Banner>
    );
  }

  return (
    <Banner
      tone="warn"
      actions={
        <>
          <Button variant="primary" loading={working} onClick={run}>
            {verb === "pause" ? t("bulkConfirmPause") : t("bulkConfirmResume")}
          </Button>
          <Button onClick={onCancel}>{t("bulkCancel")}</Button>
        </>
      }
    >
      <p>
        {verb === "pause"
          ? t("bulkPauseAsk", { n: targets.length, skipped })
          : t("bulkResumeAsk", { n: targets.length, skipped })}
      </p>
      {verb === "resume" && external.length > 0 && (
        <Checkbox
          label={t("bulkConfirmExternal", { addresses: external.join(", ") })}
          checked={confirmed}
          onChange={setConfirmed}
        />
      )}
      {needCode && (
        <TextInput
          label={t("schCode")}
          inputMode="numeric"
          autoComplete="one-time-code"
          value={code}
          maxLength={8}
          onChange={(e) => setCode(e.target.value)}
        />
      )}
      {error !== null && (
        <p role="alert" className="rp-error">
          {error}
        </p>
      )}
    </Banner>
  );
}
