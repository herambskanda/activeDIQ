import { type FormEvent, useEffect, useMemo, useRef, useState } from "react";

import {
  Banner,
  Button,
  Checkbox,
  Link,
  Select,
  SegmentedControl,
  SideSheet,
  TextInput,
  type Token,
  TokenInput,
} from "../../ds/components";
import { ApiError } from "../../api/client";
import { reverifyStepUp } from "../../app/access";
import {
  type ApiClient,
  createSchedule,
  type Definition,
  failureOf,
  type Failure,
  hasMailRelay,
  type Preview,
  previewCreateSchedule,
  problemCode,
  type Schedule,
} from "./api";
import { t } from "./messages";
import { formatTime, type View } from "./model";
import {
  buildWrite,
  DEFAULT_TIME,
  emptyForm,
  externalOf,
  type Frequency,
  isEmail,
  type Problem,
  type ScheduleForm,
  scheduleZone,
  validate,
  weekdayOptions,
} from "./schedule-model";
import { formatName } from "./export-control";

/** How long typing pauses before the preview is asked for again. */
export const PREVIEW_DEBOUNCE_MS = 300;

type PreviewState =
  | { readonly status: "idle" }
  | { readonly status: "loading" }
  | { readonly status: "ready"; readonly preview: Preview }
  | { readonly status: "failed"; readonly failure: Failure };

const dayOptions = () => [
  ...Array.from({ length: 28 }, (_, i) => ({
    value: String(i + 1),
    label: t("schDayN", { n: i + 1 }),
  })),
  { value: "last", label: t("schDayLast") },
];

const valueText = (v: Preview["steps"][number]["changes"][number]["after"]): string => {
  switch (v.kind) {
    case "text":
      return v.value;
    case "textList":
      return v.values.join(", ");
    case "integer":
      return String(v.value);
    case "boolean":
      return v.value ? "yes" : "no";
    case "time":
      return formatTime(v.value);
    case "redacted":
      return "•••";
    default:
      return "—";
  }
};

/** The Action preview: what saving writes, field by field. It is the confirmation, not a step before it. */
function PreviewDiff({ state }: { readonly state: PreviewState }) {
  if (state.status === "idle") return <p className="diq-hint">{t("schPreviewIdle")}</p>;
  if (state.status === "loading") return <p role="status">{t("schPreviewLoading")}</p>;
  if (state.status === "failed") {
    return (
      <p role="alert" className="rp-error">
        {t("schPreviewFailed", { detail: state.failure.detail })}
      </p>
    );
  }
  const p = state.preview;
  const changes = p.steps.flatMap((s) => s.changes);
  return (
    <div className="rp-preview">
      {p.outcome === "refused" && (
        <p role="alert" className="rp-error">
          {t("schPreviewBlocked", { codes: p.blocked.map((b) => b.code).join(", ") })}
        </p>
      )}
      {p.outcome === "no_change" || changes.length === 0 ? (
        <p>{t("schPreviewNoChange")}</p>
      ) : (
        <dl className="rp-diff">
          {changes.map((c) => (
            <div key={c.field}>
              <dt>{c.field}</dt>
              <dd>
                {c.before.kind !== "absent" && <del>{valueText(c.before)} </del>}
                <ins>{valueText(c.after)}</ins>
              </dd>
            </div>
          ))}
        </dl>
      )}
      {p.stepUpRequired && <p className="diq-hint">{t("schPreviewStepUp")}</p>}
      {p.undo.possible && <p className="diq-hint">{t("schPreviewUndo")}</p>}
    </div>
  );
}

export interface SavedSchedule {
  readonly schedule: Schedule | null;
  readonly operationId: string | null;
}

/**
 * The schedule side sheet (spec 8.4, design 2). It is the Action preview: every change of the form asks
 * the server what saving would do and shows it, including the external-recipient confirmation, and
 * Save is the confirm, so a schedule takes four interactions (five with an external recipient). The
 * report, preset, filters and columns are the ones on screen, pinned to the definition's version.
 */
export function ScheduleSheet({
  client,
  definition,
  view,
  open,
  onClose,
  onSaved,
}: {
  readonly client: ApiClient;
  readonly definition: Definition;
  readonly view: View;
  readonly open: boolean;
  readonly onClose: () => void;
  readonly onSaved: (saved: SavedSchedule, name: string) => void;
}) {
  const presetName = definition.presets.find((p) => p.id === view.preset)?.name;
  const defaultName = presetName ? `${definition.name} · ${presetName}` : definition.name;
  const formats = definition.exportFormats;
  const [form, setForm] = useState<ScheduleForm>(() => emptyForm(defaultName, formats[0] ?? "csv"));
  const [tokens, setTokens] = useState<readonly Token[]>([]);
  const [query, setQuery] = useState("");
  const [preview, setPreview] = useState<PreviewState>({ status: "idle" });
  const [problems, setProblems] = useState<readonly Problem[]>([]);
  const [saving, setSaving] = useState(false);
  const [serverError, setServerError] = useState<{ title: string; text: string } | null>(null);
  const [needCode, setNeedCode] = useState(false);
  const [code, setCode] = useState("");
  const zone = useMemo(scheduleZone, []);
  // Said only when the server says so: a caller who may not read the settings sees no note.
  const [noRelay, setNoRelay] = useState(false);
  useEffect(() => {
    if (!open) return;
    const c = new AbortController();
    hasMailRelay(client, c.signal).then(
      (has) => !c.signal.aborted && setNoRelay(!has),
      () => !c.signal.aborted && setNoRelay(false),
    );
    return () => c.abort();
  }, [client, open]);
  const nameRef = useRef<HTMLInputElement>(null);

  const set = (patch: Partial<ScheduleForm>) => setForm((f) => ({ ...f, ...patch }));
  const recipients = tokens.filter((tk) => !tk.invalid).map((tk) => tk.id);
  const live: ScheduleForm = { ...form, recipients };
  const [external, setExternal] = useState<readonly string[]>([]);

  // Ask the server what saving would do whenever the form is complete enough to be a request.
  const key = JSON.stringify([
    live,
    view.preset,
    view.days,
    view.filters,
    view.columns,
    view.subjects,
  ]);
  useEffect(() => {
    if (!open) return;
    const write = buildWrite(live, definition, view, zone, []);
    const early = validate(live, definition, []).filter(
      (p) => p.field !== "confirm" && p.field !== "name",
    );
    if (write === null || early.length > 0) {
      setPreview({ status: "idle" });
      setExternal([]);
      return;
    }
    const c = new AbortController();
    setPreview({ status: "loading" });
    const timer = setTimeout(() => {
      previewCreateSchedule(client, write, c.signal).then(
        (p) => {
          if (c.signal.aborted) return;
          setPreview({ status: "ready", preview: p });
          // The addresses the server says leave the organisation; a changed set needs a fresh tick.
          const now = externalOf(p);
          setExternal((before) => {
            if (before.join("\n") !== now.join("\n"))
              setForm((f) => ({ ...f, confirmedExternal: false }));
            return now;
          });
        },
        (e: unknown) =>
          !c.signal.aborted && setPreview({ status: "failed", failure: failureOf(e) }),
      );
    }, PREVIEW_DEBOUNCE_MS);
    return () => {
      clearTimeout(timer);
      c.abort();
    };
    // `key` carries every input of the request.
  }, [client, open, key]);

  const parse = (text: string): Token | null => {
    const address = text.trim();
    if (address === "") return null;
    return isEmail(address)
      ? { id: address, label: address }
      : { id: address, label: address, invalid: true };
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const found: Problem[] = validate(live, definition, external);
    for (const tk of tokens) {
      if (tk.invalid)
        found.push({ field: "recipients", text: t("schNotEmail", { text: tk.label }) });
    }
    if (preview.status === "ready" && preview.preview.outcome === "refused") {
      found.push({
        field: "frequency",
        text: t("schPreviewBlocked", {
          codes: preview.preview.blocked.map((b) => b.code).join(", "),
        }),
      });
    }
    setProblems(found);
    setServerError(null);
    if (found.length > 0) return;
    const write = buildWrite(live, definition, view, zone, external);
    if (write === null) return;
    setSaving(true);
    try {
      if (needCode) await reverifyStepUp(client, code.trim());
      const saved = await createSchedule(client, write);
      setSaving(false);
      onSaved({ schedule: saved.schedule, operationId: saved.operationId }, write.name);
    } catch (err) {
      setSaving(false);
      const f = failureOf(err);
      const codeOf = err instanceof ApiError ? problemCode(err.problem) : undefined;
      if (f.kind === "step-up") {
        setNeedCode(true);
        setServerError({ title: f.title, text: f.detail });
      } else if (codeOf === "name_taken") {
        setProblems([{ field: "name", text: t("schNameTaken") }]);
      } else if (codeOf === "external_not_permitted") {
        setServerError({
          title: t("schProblemsTitle"),
          text: t("schExternalNotPermitted", { addresses: external.join(", ") }),
        });
      } else if (codeOf === "report-scope-empty" || codeOf === "report-scope-unsupported") {
        setServerError({ title: t("schProblemsTitle"), text: t("schScopeRefused") });
      } else {
        setServerError({
          title: t("schProblemsTitle"),
          text: t("schSaveFailed", { detail: f.detail }),
        });
      }
    }
  };

  const at = (field: Problem["field"]) => problems.find((p) => p.field === field)?.text;
  const frequency = form.frequency;
  const choices: { value: Frequency; label: string }[] = [
    ...(definition.minScheduleIntervalHours <= 1
      ? [{ value: "hourly" as const, label: t("schHourly") }]
      : []),
    { value: "daily", label: t("schDaily") },
    { value: "weekly", label: t("schWeekly") },
    { value: "monthly", label: t("schMonthly") },
  ];

  return (
    <SideSheet
      open={open}
      onClose={onClose}
      width="wide"
      title={t("scheduleTitle")}
      description={t("scheduleSubtitle", { name: definition.name })}
    >
      <form className="rp-sheet" onSubmit={submit} noValidate>
        {noRelay && (
          <Banner tone="warn" title={t("schNoRelayTitle")}>
            <p>
              {t("schNoRelayBody")} <Link to="/settings/mail">{t("schNoRelayLink")}</Link>
            </p>
          </Banner>
        )}

        <section aria-label={t("schWhatRuns")}>
          <h3 className="rp-sheet__h">{t("schWhatRuns")}</h3>
          <p>
            {t("schWhatRunsBody", {
              name: definition.name,
              preset: String(presetName !== undefined),
              presetName: presetName ?? "",
              version: definition.version,
            })}
          </p>
        </section>

        <TextInput
          label={t("schName")}
          value={form.name}
          inputRef={nameRef}
          error={at("name")}
          maxLength={120}
          onChange={(e) => set({ name: e.target.value })}
        />

        <SegmentedControl
          label={t("schFrequency")}
          options={choices}
          value={frequency}
          error={at("frequency")}
          onChange={(v) =>
            set({ frequency: (v as Frequency | null) ?? null, time: form.time || DEFAULT_TIME })
          }
        />
        {frequency === "hourly" && (
          <TextInput
            label={t("schEveryHoursLabel")}
            inputMode="numeric"
            value={form.everyHours}
            error={at("everyHours")}
            onChange={(e) => set({ everyHours: e.target.value })}
          />
        )}
        {frequency === "weekly" && (
          <Select
            label={t("schWeekday")}
            options={weekdayOptions()}
            value={form.weekday}
            onChange={(v) => set({ weekday: v })}
          />
        )}
        {frequency === "monthly" && (
          <Select
            label={t("schDayOfMonth")}
            options={dayOptions()}
            value={form.dayOfMonth}
            onChange={(v) => set({ dayOfMonth: v })}
          />
        )}
        {frequency !== null && frequency !== "hourly" && (
          <TextInput
            label={t("schTime")}
            type="time"
            value={form.time}
            error={at("time")}
            onChange={(e) => set({ time: e.target.value })}
          />
        )}
        <p className="diq-hint">{t("schZone", { zone })}</p>

        <TokenInput
          label={t("schRecipients")}
          value={tokens}
          onChange={setTokens}
          query={query}
          onQueryChange={setQuery}
          parse={parse}
          hint={t("schRecipientsHint")}
          error={at("recipients")}
          tokensLabel={t("schRecipientsTokens")}
          removeLabel={(tk) => t("schRemoveRecipient", { name: tk.label })}
        />
        <p className="diq-hint">{t("schOwnerSees")}</p>

        {formats.length > 1 && (
          <Select
            label={t("schFormat")}
            options={formats.map((f) => ({ value: f, label: formatName(f) }))}
            value={form.format}
            onChange={(v) => set({ format: v })}
          />
        )}
        <Checkbox
          label={t("schNotifyOnly")}
          description={t("schNotifyOnlyHint")}
          checked={form.notifyOnlyIfData}
          onChange={(v) => set({ notifyOnlyIfData: v })}
        />

        <section aria-label={t("schPreviewTitle")} aria-live="polite">
          <h3 className="rp-sheet__h">{t("schPreviewTitle")}</h3>
          <PreviewDiff state={preview} />
        </section>

        {external.length > 0 && (
          <Checkbox
            label={t("schExternalBox", { addresses: external.join(", ") })}
            checked={form.confirmedExternal}
            error={at("confirm")}
            onChange={(v) => set({ confirmedExternal: v })}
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
        {needCode && <p className="diq-hint">{t("schCodeHint")}</p>}

        {problems.length > 0 && (
          <ul role="alert" className="rp-problems" aria-label={t("schProblemsTitle")}>
            {problems.map((p, i) => (
              <li key={`${p.field}${i}`}>{p.text}</li>
            ))}
          </ul>
        )}
        {serverError !== null && (
          <Banner tone="crit" title={serverError.title}>
            <p>{serverError.text}</p>
          </Banner>
        )}

        <div className="rp-sheet__actions">
          <Button type="submit" variant="primary" loading={saving}>
            {saving ? t("schSaving") : t("schSave")}
          </Button>
          <Button type="button" onClick={onClose}>
            {t("schCancel")}
          </Button>
        </div>
      </form>
    </SideSheet>
  );
}
