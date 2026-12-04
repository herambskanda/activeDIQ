import { describe, expect, it } from "vitest";

import type { Schedule } from "./api";
import { parseView } from "./model";
import {
  attentionOf,
  buildRecurrence,
  buildWrite,
  emptyForm,
  externalRecipients,
  isEmail,
  recurrenceText,
  validate,
} from "./schedule-model";

const definition = {
  id: "usr-03",
  version: 4,
  columns: [],
  minScheduleIntervalHours: 1,
  presets: [
    { id: "recent", name: "Recent", meName: null, periodDays: 30, columns: [], filters: [] },
  ],
};
const form = (over = {}) => ({ ...emptyForm("N", "csv"), ...over });

describe("recurrence", () => {
  it("builds the spec presets: Daily 08:00, Weekly Monday 08:00, Monthly 1st 08:00, and the last day", () => {
    expect(buildRecurrence(form({ frequency: "daily" }))).toEqual({ kind: "daily", time: "08:00" });
    expect(buildRecurrence(form({ frequency: "weekly" }))).toEqual({
      kind: "weekly",
      time: "08:00",
      weekdays: [1],
    });
    expect(buildRecurrence(form({ frequency: "monthly" }))).toEqual({
      kind: "monthly_day",
      time: "08:00",
      dayOfMonth: 1,
    });
    expect(buildRecurrence(form({ frequency: "monthly", dayOfMonth: "last" }))).toEqual({
      kind: "monthly_last_day",
      time: "08:00",
    });
  });
  it("has no recurrence until one is chosen, and refuses a bad hour count", () => {
    expect(buildRecurrence(form())).toBeNull();
    expect(buildRecurrence(form({ frequency: "hourly", everyHours: "0" }))).toBeNull();
    expect(buildRecurrence(form({ frequency: "hourly", everyHours: "6" }))).toEqual({
      kind: "hourly",
      everyHours: 6,
      minute: 0,
    });
  });
  it("says it in words with the zone", () => {
    expect(recurrenceText({ kind: "monthly_day", dayOfMonth: 1, time: "08:00" }, "UTC")).toBe(
      "Monthly on day 1 at 08:00 (UTC)",
    );
  });
});

describe("validation", () => {
  const texts = (f: ReturnType<typeof form>, external: string[] = [], min = 1) =>
    validate(f, { minScheduleIntervalHours: min }, external).map((p) => p.text);
  it("names every missing piece", () => {
    expect(texts(form({ name: " " }))).toEqual([
      "Give the schedule a name.",
      "Choose when it runs.",
      "Add at least one recipient.",
    ]);
  });
  it("refuses hourly for a report that cannot run that often", () => {
    expect(texts(form({ frequency: "hourly", recipients: ["a@b.co"] }), [], 24)[0]).toContain(
      "no more often than every 24 hours",
    );
  });
  it("needs the external confirmation ticked", () => {
    const f = form({ frequency: "daily", recipients: ["x@y.co"] });
    expect(texts(f, ["x@y.co"])).toEqual([
      "Tick the box to confirm data leaves your organisation.",
    ]);
    expect(texts({ ...f, confirmedExternal: true }, ["x@y.co"])).toEqual([]);
  });
  it("accepts and rejects addresses", () => {
    expect(isEmail("a@b.co")).toBe(true);
    expect(isEmail("a b@c.co")).toBe(false);
    expect(isEmail("nope")).toBe(false);
  });
});

describe("the request", () => {
  it("pins the definition version and the preset and carries the confirmation", () => {
    const view = parseView(new URLSearchParams("preset=recent&days=90"));
    const body = buildWrite(
      form({ frequency: "daily", recipients: ["x@y.co"], notifyOnlyIfData: true }),
      definition,
      view,
      "UTC",
      ["x@y.co"],
    );
    expect(body).not.toBeNull();
    expect(body).toMatchObject({
      definitionId: "usr-03",
      definitionVersion: 4,
      presetId: "recent",
      parameters: { period: { kind: "last_days", days: 90 } },
      notifyOnlyIfData: true,
      timeZone: "UTC",
      confirmedExternal: ["x@y.co"],
    });
    expect(buildWrite(form(), definition, view, "UTC", [])).toBeNull();
  });
});

describe("schedule state", () => {
  const base = { state: "active", recipients: [], lastRun: undefined } as unknown as Schedule;
  it("flags owner pauses, failed deliveries and quiet runs", () => {
    expect(attentionOf({ ...base, state: "paused", pausedReason: "owner_disabled" })).toBe(
      "paused-owner",
    );
    expect(
      attentionOf({ ...base, lastRun: { runId: "r", startedAt: "", outcome: "nothing_to_send" } }),
    ).toBe("nothing-to-send");
    const failed = {
      ...base,
      recipients: [
        {
          kind: "email",
          address: "a@b.co",
          external: true,
          formats: [],
          delivery: { state: "failed", updatedAt: null },
        },
      ],
    } as unknown as Schedule;
    expect(attentionOf(failed)).toBe("failed");
    expect(externalRecipients(failed)).toEqual(["a@b.co"]);
    expect(attentionOf(base)).toBeNull();
  });
});
