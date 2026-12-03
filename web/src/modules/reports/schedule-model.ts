// The schedule sheet's logic without any screen: the form, what it validates, the request it builds
// and the words for a schedule's recurrence and state. The API validates again; this only saves a trip
// and puts each message next to its field (spec 8.4).
import type {
  Definition,
  Preview,
  Recipient,
  Recurrence,
  RecipientView,
  Schedule,
  ScheduleWrite,
} from "./api";
import { buildRunBody, type View } from "./model";
import { t } from "./messages";

export type Frequency = "hourly" | "daily" | "weekly" | "monthly";

export interface ScheduleForm {
  readonly name: string;
  /** Not preselected: a silent default schedule is the wrong kind of speed for something that e-mails data. */
  readonly frequency: Frequency | null;
  readonly everyHours: string;
  readonly time: string;
  /** 1 Monday to 7 Sunday. */
  readonly weekday: string;
  /** "1" to "28", or "last". */
  readonly dayOfMonth: string;
  readonly format: string;
  readonly recipients: readonly string[];
  readonly notifyOnlyIfData: boolean;
  readonly confirmedExternal: boolean;
}

/** The presets of spec 8.4: Daily 08:00, Weekly Monday 08:00, Monthly 1st 08:00. */
export const DEFAULT_TIME = "08:00";

export const emptyForm = (name: string, format: string): ScheduleForm => ({
  name,
  frequency: null,
  everyHours: "6",
  time: DEFAULT_TIME,
  weekday: "1",
  dayOfMonth: "1",
  format,
  recipients: [],
  notifyOnlyIfData: false,
  confirmedExternal: false,
});

const EMAIL = /^[^\s@<>()[\]\\,;:"]+@[^\s@<>()[\]\\,;:"]+\.[^\s@<>()[\]\\,;:"]+$/;
export const isEmail = (text: string) => text.length <= 254 && EMAIL.test(text);

/** Recipients per schedule: the cap of spec 8.3. */
export const MAX_RECIPIENTS = 50;

export function buildRecurrence(f: ScheduleForm): Recurrence | null {
  switch (f.frequency) {
    case "hourly": {
      const n = Number(f.everyHours);
      return Number.isInteger(n) && n >= 1 && n <= 23
        ? { kind: "hourly", everyHours: n, minute: 0 }
        : null;
    }
    case "daily":
      return { kind: "daily", time: f.time };
    case "weekly":
      return { kind: "weekly", time: f.time, weekdays: [Number(f.weekday)] };
    case "monthly":
      return f.dayOfMonth === "last"
        ? { kind: "monthly_last_day", time: f.time }
        : { kind: "monthly_day", time: f.time, dayOfMonth: Number(f.dayOfMonth) };
    default:
      return null;
  }
}

export interface Problem {
  readonly field: "name" | "frequency" | "everyHours" | "time" | "recipients" | "confirm";
  readonly text: string;
}

/**
 * What stops Save before the server is asked. `external` is the set the preview named: every one needs
 * the confirmation ticked ("Data leaves your organisation").
 */
export function validate(
  f: ScheduleForm,
  definition: Pick<Definition, "minScheduleIntervalHours">,
  external: readonly string[],
): Problem[] {
  const out: Problem[] = [];
  if (f.name.trim() === "") out.push({ field: "name", text: t("schNameRequired") });
  if (f.name.length > 120) out.push({ field: "name", text: t("schNameTooLong") });
  if (f.frequency === null) {
    out.push({ field: "frequency", text: t("schChooseWhen") });
  } else if (f.frequency === "hourly") {
    if (definition.minScheduleIntervalHours > 1) {
      out.push({
        field: "frequency",
        text: t("schTooOften", { hours: definition.minScheduleIntervalHours }),
      });
    } else if (buildRecurrence(f) === null) {
      out.push({ field: "everyHours", text: t("schEveryHours") });
    }
  } else if (!/^([01]\d|2[0-3]):[0-5]\d$/.test(f.time)) {
    out.push({ field: "time", text: t("schTimeInvalid") });
  }
  if (f.recipients.length === 0) out.push({ field: "recipients", text: t("schAddRecipient") });
  if (f.recipients.length > MAX_RECIPIENTS) {
    out.push({ field: "recipients", text: t("schTooManyRecipients", { max: MAX_RECIPIENTS }) });
  }
  if (external.length > 0 && !f.confirmedExternal) {
    out.push({ field: "confirm", text: t("schConfirmExternal") });
  }
  return out;
}

/** The request body for preview and create: the report exactly as on screen, pinned to its version. */
export function buildWrite(
  f: ScheduleForm,
  definition: Pick<Definition, "id" | "version" | "columns" | "presets">,
  view: View,
  timeZone: string,
  confirmedExternal: readonly string[],
): ScheduleWrite | null {
  const recurrence = buildRecurrence(f);
  if (recurrence === null) return null;
  const preset = definition.presets.find((p) => p.id === view.preset);
  const run = buildRunBody(definition, preset, view, null);
  const recipients: Recipient[] = f.recipients.map((address) => ({
    kind: "email",
    address,
    formats: [f.format as "csv"],
  }));
  return {
    definitionId: definition.id,
    definitionVersion: definition.version,
    name: f.name.trim(),
    notifyOnlyIfData: f.notifyOnlyIfData,
    ...(run.parameters ? { parameters: run.parameters } : {}),
    ...(view.preset ? { presetId: view.preset } : {}),
    recipients,
    recurrence,
    timeZone,
    ...(confirmedExternal.length > 0 ? { confirmedExternal: [...confirmedExternal] } : {}),
  };
}

/** The addresses the preview says leave the organisation (requiredConfirmations of kind external_recipients). */
export function externalOf(preview: Preview | null): string[] {
  if (preview === null) return [];
  return preview.requiredConfirmations
    .filter((c) => c.kind === "external_recipients")
    .flatMap((c) => c.items);
}

// ---- words -----------------------------------------------------------------------------------

const WEEKDAYS = [1, 2, 3, 4, 5, 6, 7] as const;
export const weekdayName = (n: number) =>
  t(
    `weekday${n}` as
      "weekday1" | "weekday2" | "weekday3" | "weekday4" | "weekday5" | "weekday6" | "weekday7",
  );
export const weekdayOptions = () =>
  WEEKDAYS.map((n) => ({ value: String(n), label: weekdayName(n) }));

export function recurrenceText(r: Recurrence, zone: string): string {
  switch (r.kind) {
    case "hourly":
      return t("recHourly", { n: r.everyHours, zone });
    case "daily":
      return t("recDaily", { time: r.time, zone });
    case "weekly":
      return t("recWeekly", { days: r.weekdays.map(weekdayName).join(", "), time: r.time, zone });
    case "monthly_day":
      return t("recMonthly", { day: r.dayOfMonth, time: r.time, zone });
    case "monthly_last_day":
      return t("recMonthlyLast", { time: r.time, zone });
    case "custom_hours":
      return t("recCustom", { n: r.every, unit: "hours", zone });
    case "custom_days":
      return t("recCustom", { n: r.every, unit: "days", zone });
    case "custom_weeks":
      return t("recCustom", { n: r.every, unit: "weeks", zone });
    case "custom_months":
      return t("recCustom", { n: r.every, unit: "months", zone });
  }
}

/** A recipient's own label: the address, or the account id when only that is stored. */
export const recipientLabel = (r: RecipientView) => (r.kind === "email" ? r.address : r.accountId);

/** The external addresses of a stored schedule, as classified now: what a resume must confirm (R5). */
export const externalRecipients = (s: Schedule): string[] =>
  s.recipients.flatMap((r) => (r.kind === "email" && r.external ? [r.address] : []));

export type Attention = "failed" | "paused-owner" | "nothing-to-send" | null;

/** Why a schedule needs a look; null when it is fine. */
export function attentionOf(s: Schedule): Attention {
  if (
    s.state === "paused" &&
    (s.pausedReason === "owner_disabled" || s.pausedReason === "owner_lost_permission")
  ) {
    return "paused-owner";
  }
  const failedRecipient = s.recipients.some(
    (r) => r.delivery.state === "failed" || r.delivery.state === "given_up",
  );
  if (failedRecipient || s.lastRun?.outcome === "failed" || s.lastRun?.outcome === "partly_failed")
    return "failed";
  if (s.lastRun?.outcome === "nothing_to_send") return "nothing-to-send";
  return null;
}

export function deliveryReasonText(reason: string | undefined): string {
  switch (reason) {
    case "external_not_permitted":
      return t("reasonExternalNotPermitted");
    case "address_no_longer_allowed":
      return t("reasonAddressNoLongerAllowed");
    case "attachment_too_large":
      return t("reasonAttachmentTooLarge");
    case "mail_rejected":
      return t("reasonMailRejected");
    default:
      return t("reasonInternal");
  }
}

export const deliveryStateText = (state: string) => {
  switch (state) {
    case "none_yet":
      return t("deliveryNoneYet");
    case "queued":
      return t("deliveryQueued");
    case "sent":
      return t("deliverySent");
    case "failed":
      return t("deliveryFailed");
    case "given_up":
      return t("deliveryGaveUp");
    default:
      return state;
  }
};

export const deliveryTone = (state: string): "ok" | "warn" | "crit" | "muted" =>
  state === "sent" ? "ok" : state === "failed" ? "warn" : state === "given_up" ? "crit" : "muted";

/** The viewer's IANA zone, UTC when the browser will not say. */
export function scheduleZone(): string {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";
  } catch {
    return "UTC";
  }
}
