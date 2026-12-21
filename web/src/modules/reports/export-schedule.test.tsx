// @vitest-environment jsdom
/* eslint-disable @typescript-eslint/no-non-null-assertion -- tests assert on fixtures they just built */
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { API_BASE_URL, createApiClient } from "../../api/client";
import { EXPORT_POLL_MS } from "./export-control";
import { ReportPage } from "./report-page";
import { RunDetailsPage } from "./run-details";
import { PREVIEW_DEBOUNCE_MS } from "./schedule-sheet";
import { SchedulesPage } from "./schedules-page";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

// Fixtures live in tests only (CLAUDE.md rule 6).
const RUN_ID = "11111111-1111-4111-8111-111111111111";
const EXPORT_ID = "22222222-2222-4222-8222-222222222222";
const column = (id: string, label: string) => ({
  id,
  label,
  type: "text",
  sortable: true,
  filterable: true,
  defaultVisible: true,
  choices: [],
  filterOperators: ["equals", "contains"],
});
const definition = {
  id: "usr-03",
  version: 4,
  name: "Logon activity",
  description: "Who logged on",
  category: "users",
  dataset: "inventory.users",
  freshnessKind: "synced",
  alsoKnownAs: [],
  columns: [column("name", "Name")],
  exportFormats: ["csv", "xlsx"],
  minScheduleIntervalHours: 1,
  perDc: false,
  subjectKind: "none",
  presets: [
    {
      id: "recent",
      name: "Recently logged on",
      meName: null,
      periodDays: 30,
      columns: ["name"],
      filters: [],
    },
  ],
};
const run = {
  id: RUN_ID,
  definitionId: "usr-03",
  definitionVersion: 4,
  presetId: "recent",
  state: "succeeded",
  asOf: "2026-10-31T09:41:00Z",
  createdAt: "2026-10-31T09:41:00Z",
  createdBy: { kind: "user", id: "u" },
  startedAt: "2026-10-31T09:41:00Z",
  finishedAt: "2026-10-31T09:41:02Z",
  expiresAt: null,
  digest: "abcdef0123456789abcdef",
  freshness: { state: "synced", label: "Synced 09:41", stale: [], thresholdSeconds: 3600 },
  hiddenGroups: [],
  objectsChecked: 10,
  rowCount: 3,
  scopeApplied: "Domain lab.test",
  parameters: {
    columns: ["name"],
    connectionIds: [],
    filters: [],
    includeReadOnlyDcs: false,
    ouExclude: [],
    ouInclude: [],
    subjects: [],
  },
  progress: { percent: 100, stage: "done" },
  skippedConnections: [],
};
const rows = {
  runId: RUN_ID,
  rowCount: 3,
  page: { nextCursor: null },
  columns: [column("name", "Name")],
  rows: [1, 2, 3].map((i) => ({ rowKey: `r${i}`, cells: [{ kind: "text", value: `User ${i}` }] })),
};
const exportRecord = (over: Record<string, unknown> = {}) => ({
  id: EXPORT_ID,
  runId: RUN_ID,
  format: "csv",
  state: "succeeded",
  createdAt: "2026-10-31T09:42:00Z",
  createdBy: { kind: "user", id: "u" },
  finishedAt: "2026-10-31T09:42:01Z",
  expiresAt: "2026-11-07T09:42:00Z",
  fileName: "logon-activity-recent-20261031-0942Z.csv",
  byteSize: 2048,
  rowCount: 3,
  digest: "abcdef0123456789abcdef",
  rerun: false,
  ...over,
});
const delivery = (state: string, reason?: string) => ({
  state,
  updatedAt: "2026-10-31T10:00:00Z",
  ...(reason ? { reason } : {}),
});
const schedule = (over: Record<string, unknown> = {}) => ({
  id: "33333333-3333-4333-8333-333333333333",
  name: "Monthly inactive",
  definitionId: "usr-03",
  definitionVersion: 4,
  presetId: "recent",
  ownerAccountId: "44444444-4444-4444-8444-444444444444",
  state: "active",
  recurrence: { kind: "monthly_day", dayOfMonth: 1, time: "08:00" },
  timeZone: "Europe/Berlin",
  nextRunAt: "2026-12-01T07:00:00Z",
  notifyOnlyIfData: false,
  createdAt: "2026-10-01T00:00:00Z",
  updatedAt: "2026-10-01T00:00:00Z",
  parameters: {
    columns: [],
    connectionIds: [],
    filters: [],
    includeReadOnlyDcs: false,
    ouExclude: [],
    ouInclude: [],
    showHidden: [],
    subjects: [],
  },
  recipients: [
    {
      kind: "email",
      address: "a@lab.test",
      external: false,
      formats: ["csv"],
      delivery: delivery("sent"),
    },
  ],
  lastRun: { runId: RUN_ID, outcome: "sent", startedAt: "2026-11-01T07:00:00Z" },
  ...over,
});
const preview = (over: Record<string, unknown> = {}) => ({
  action: "reports.schedule.create",
  actionVersion: 1,
  blocked: [],
  holdReason: "none",
  outcome: "ready",
  planHash: "h",
  requiredConfirmations: [],
  reversibility: "reversible",
  steps: [
    {
      changes: [
        {
          field: "name",
          before: { kind: "absent" },
          after: { kind: "text", value: "Logon activity · Recently logged on" },
        },
        {
          field: "recipients",
          before: { kind: "absent" },
          after: { kind: "textList", values: ["a@lab.test"] },
        },
      ],
      reversibility: "reversible",
      reversibilityReason: null,
      target: { kind: "store", id: null, resource: "report_schedule" },
    },
  ],
  stepUpRequired: false,
  undo: { possible: true, reversibility: "reversible" },
  ...over,
});

let calls: { method: string; url: URL; body: string }[];
let respond: (c: { method: string; path: string; body: unknown }) => Response | undefined;
let permissions: string[];
let container: HTMLElement;
let root: Root;

const json = (status: number, body: unknown, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": status >= 400 ? "application/problem+json" : "application/json",
      ...headers,
    },
  });
const problem = (status: number, title: string, code?: string, type = "about:blank") =>
  json(status, { type, title, status, ...(code ? { code } : {}) });

const client = () =>
  createApiClient({
    baseUrl: "http://localhost/api/v1",
    fetch: async (req) => {
      const url = new URL(req.url);
      const body = req.method !== "GET" ? await req.text() : "";
      calls.push({ method: req.method, url, body });
      const path = url.pathname.replace(API_BASE_URL, "");
      const custom = respond({
        method: req.method,
        path,
        body: body ? JSON.parse(body) : undefined,
      });
      if (custom) return custom;
      if (path === "/auth/session") return json(200, { permissions });
      if (path === "/reports/definitions/usr-03") return json(200, definition);
      if (path === "/reports/runs" && req.method === "POST") return json(202, run);
      if (path.endsWith("/rows")) return json(200, rows);
      if (path === "/reports/schedules/previews/create") return json(200, preview());
      return problem(404, "not found");
    },
  });

async function settle(ms = 0) {
  await act(async () => {
    await vi.advanceTimersByTimeAsync(ms);
  });
}
async function mount(ui: React.ReactNode, path: string) {
  window.history.replaceState(null, "", path);
  await act(async () => {
    root.render(ui);
  });
  await settle(0);
}
const text = () => document.body.textContent ?? "";
const find = <T extends Element>(selector: string, match: string | RegExp) =>
  [...document.querySelectorAll<T>(selector)].find((x) =>
    typeof match === "string" ? x.textContent === match : match.test(x.textContent ?? ""),
  );
const button = (name: string | RegExp) => {
  const b = find<HTMLButtonElement>("button", name);
  if (!b) throw new Error(`no button ${String(name)}; page: ${text().slice(0, 600)}`);
  return b;
};
const click = async (el: Element, wait = 0) => {
  await act(async () => {
    el.dispatchEvent(new MouseEvent("click", { bubbles: true }));
  });
  await settle(wait);
};
const setValue = async (input: HTMLInputElement, value: string) => {
  const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;
  await act(async () => {
    setter?.call(input, value);
    input.dispatchEvent(new Event("input", { bubbles: true }));
  });
};
const press = async (el: Element, key: string) => {
  await act(async () => {
    el.dispatchEvent(new KeyboardEvent("keydown", { key, bubbles: true, cancelable: true }));
  });
};
const radio = (label: string) => {
  const l = find<HTMLLabelElement>("label", label);
  if (!l) throw new Error(`no choice ${label}`);
  return (l.querySelector("input") ?? document.getElementById(l.htmlFor)) as HTMLInputElement;
};
const field = (label: string) => {
  const l = find<HTMLLabelElement>("label", label);
  if (!l) throw new Error(`no field ${label}`);
  return (l.querySelector("input") ?? document.getElementById(l.htmlFor)) as HTMLInputElement;
};
const post = (suffix: string) =>
  calls.filter((c) => c.method === "POST" && c.url.pathname.endsWith(suffix));

beforeEach(() => {
  vi.useFakeTimers();
  calls = [];
  respond = () => undefined;
  permissions = ["reports.run", "reports.export", "reports.schedule", "reports.deliver.external"];
  container = document.createElement("div");
  document.body.append(container);
  root = createRoot(container);
});
afterEach(() => {
  act(() => root.unmount());
  container.remove();
  vi.useRealTimers();
});

describe("export from the results", () => {
  it("offers exactly the formats the definition lists, and starts one from two interactions", async () => {
    respond = ({ method, path }) =>
      path === `/reports/runs/${RUN_ID}/exports` && method === "POST"
        ? json(202, exportRecord({ state: "queued", fileName: null, byteSize: null }))
        : path === `/reports/exports/${EXPORT_ID}`
          ? json(200, exportRecord())
          : undefined;
    await mount(<ReportPage client={client()} />, "/reports/usr-03?preset=recent");
    await click(button("Export")); // interaction 1
    const items = [...document.querySelectorAll('[role="menuitem"]')].map((e) => e.textContent);
    expect(items).toHaveLength(2);
    expect(items[0]).toContain("CSV");
    expect(items[1]).toContain("XLSX");
    expect(items.join()).not.toContain("PDF");
    await click(find('[role="menuitem"]', /^CSV/)!); // interaction 2
    expect(post("/exports")).toHaveLength(1);
    expect(JSON.parse(post("/exports")[0]!.body)).toEqual({ format: "csv" });
    await settle(EXPORT_POLL_MS);
    const download = find<HTMLAnchorElement>("a", "Download")!;
    expect(download.getAttribute("href")).toBe(`${API_BASE_URL}/reports/exports/${EXPORT_ID}/file`);
    expect(text()).toContain("logon-activity-recent-20261031-0942Z.csv");
    expect(find<HTMLAnchorElement>("a", "Run details")!.getAttribute("href")).toBe(
      `/reports/usr-03/runs/${RUN_ID}?export=${EXPORT_ID}`,
    );
  });

  it("E opens the menu and the format's key starts the export", async () => {
    respond = ({ method, path }) =>
      path === `/reports/runs/${RUN_ID}/exports` && method === "POST"
        ? json(202, exportRecord())
        : undefined;
    await mount(<ReportPage client={client()} />, "/reports/usr-03?preset=recent");
    await act(async () => {
      document.body.dispatchEvent(new KeyboardEvent("keydown", { key: "e", bubbles: true }));
    });
    expect(document.querySelector('[role="menu"]')).not.toBeNull();
    const menu = document.querySelector('[role="menu"]')!;
    await act(async () => {
      (menu.closest("[tabindex]") ?? menu).dispatchEvent(
        new KeyboardEvent("keydown", { key: "x", bubbles: true }),
      );
    });
    await settle(0);
    expect(JSON.parse(post("/exports")[0]!.body)).toEqual({ format: "xlsx" });
  });

  it("says why when the server refuses an export, creates no file and offers no download", async () => {
    respond = ({ method, path }) =>
      path === `/reports/runs/${RUN_ID}/exports` && method === "POST"
        ? json(422, {
            type: "/problems/report-row-cap-exceeded",
            title: "Too many rows",
            status: 422,
            detail: "This export has 1,400,000 rows. CSV allows 1,000,000. Narrow the filters.",
          })
        : undefined;
    await mount(<ReportPage client={client()} />, "/reports/usr-03?preset=recent");
    await click(button("Export"));
    await click(find('[role="menuitem"]', /^CSV/)!);
    expect(text()).toContain(
      "This export has 1,400,000 rows. CSV allows 1,000,000. Narrow the filters.",
    );
    expect(text()).toContain("No file was created.");
    expect(find("a", "Download")).toBeUndefined();
  });

  it("shows disabled Export and Schedule with the reason when the role lacks both", async () => {
    permissions = ["reports.run"];
    await mount(<ReportPage client={client()} />, "/reports/usr-03?preset=recent");
    expect(button("Export").disabled).toBe(true);
    expect(button("Schedule").disabled).toBe(true);
    expect(text()).toContain("You can run this report but not export or schedule it.");
    expect(document.querySelector('[role="menu"]')).toBeNull();
  });

  it("offers neither button on a run with no rows", async () => {
    respond = ({ method, path }) =>
      path === "/reports/runs" && method === "POST"
        ? json(202, { ...run, rowCount: 0 })
        : undefined;
    await mount(<ReportPage client={client()} />, "/reports/usr-03?preset=recent");
    expect(find("button", "Export")).toBeUndefined();
    expect(find("button", "Schedule")).toBeUndefined();
  });
});

describe("the schedule sheet", () => {
  const openAndFill = async (address: string) => {
    await click(button("Schedule")); // 1
    await click(radio("Monthly")); // 2
    const input = field("Recipients");
    await setValue(input, address);
    await press(input, "Enter"); // 3 (the typed address is a field)
    await settle(PREVIEW_DEBOUNCE_MS);
  };

  it("saves an internal schedule in four interactions, with the on-screen report pinned to its version", async () => {
    respond = ({ method, path }) =>
      path === "/reports/schedules" && method === "POST"
        ? json(201, schedule(), { "ActiveDIQ-Operation-Id": "op-1", ETag: '"1"' })
        : undefined;
    await mount(<ReportPage client={client()} />, "/reports/usr-03?preset=recent");
    await openAndFill("a@lab.test");
    expect(post("/previews/create")).toHaveLength(1);
    expect(text()).toContain("What saving will change");
    expect(text()).toContain("Logon activity · Recently logged on");
    await click(button("Save schedule")); // 4
    const body = JSON.parse(post("/reports/schedules")[0]!.body);
    expect(body).toMatchObject({
      definitionId: "usr-03",
      definitionVersion: 4,
      presetId: "recent",
      name: "Logon activity · Recently logged on",
      recurrence: { kind: "monthly_day", dayOfMonth: 1, time: "08:00" },
      recipients: [{ kind: "email", address: "a@lab.test", formats: ["csv"] }],
    });
    expect(body.confirmedExternal).toBeUndefined();
    expect(text()).toContain("saved");
    expect(document.querySelector('[role="dialog"]')).toBeNull();
  });

  it("says no mail server is set, with a way to set one, only when the server says so", async () => {
    respond = ({ path }) =>
      path === "/notify/settings" ? json(200, { allowedDomains: [] }) : undefined;
    await mount(<ReportPage client={client()} />, "/reports/usr-03?preset=recent");
    await click(button("Schedule"));
    expect(text()).toContain("No mail server is set");
    expect(find<HTMLAnchorElement>("a", "Open mail settings")!.getAttribute("href")).toBe(
      "/settings/mail",
    );
  });

  it("shows the server's sentence when the export file store is not set up", async () => {
    const detail = "exports are not available: the file store is not set up.";
    respond = ({ method, path }) =>
      path === `/reports/runs/${RUN_ID}/exports` && method === "POST"
        ? json(503, { type: "about:blank", title: "Not ready", status: 503, detail })
        : undefined;
    await mount(<ReportPage client={client()} />, "/reports/usr-03?preset=recent");
    await click(button("Export"));
    await click(find('[role="menuitem"]', /^CSV/)!);
    expect(text()).toContain(detail);
  });

  it("asks for the external confirmation inside the preview, and refuses to save without it", async () => {
    respond = ({ method, path }) => {
      if (path === "/reports/schedules/previews/create")
        return json(
          200,
          preview({
            stepUpRequired: false,
            requiredConfirmations: [{ kind: "external_recipients", items: ["x@partner.test"] }],
          }),
        );
      if (path === "/reports/schedules" && method === "POST")
        return json(201, schedule(), { "ActiveDIQ-Operation-Id": "op-2" });
      return undefined;
    };
    await mount(<ReportPage client={client()} />, "/reports/usr-03?preset=recent");
    await openAndFill("x@partner.test");
    expect(text()).toContain("Data leaves your organisation: x@partner.test. I confirm.");
    await click(button("Save schedule"));
    expect(post("/reports/schedules")).toHaveLength(0);
    expect(document.querySelector('[role="alert"]')?.textContent).toContain(
      "Tick the box to confirm data leaves your organisation.",
    );
    await click(radioLike(/Data leaves your organisation/)); // 4
    await click(button("Save schedule")); // 5
    expect(JSON.parse(post("/reports/schedules")[0]!.body).confirmedExternal).toEqual([
      "x@partner.test",
    ]);
  });

  it("keeps the form and asks for the authenticator code when the server wants a fresh check", async () => {
    let first = true;
    respond = ({ method, path }) => {
      if (path === "/reports/schedules" && method === "POST") {
        if (first) {
          first = false;
          return problem(
            401,
            "A fresh multi-factor check is required",
            undefined,
            "/problems/step-up-required",
          );
        }
        return json(201, schedule(), { "ActiveDIQ-Operation-Id": "op-3" });
      }
      if (path === "/auth/step-up") return new Response(null, { status: 204 });
      return undefined;
    };
    await mount(<ReportPage client={client()} />, "/reports/usr-03?preset=recent");
    await openAndFill("a@lab.test");
    await click(button("Save schedule"));
    expect(text()).toContain("A fresh second-factor check is needed");
    expect(text()).toContain("Enter the code from your authenticator app");
    expect(field("Recipients")).toBeTruthy();
    await setValue(field("Authenticator code"), "123456");
    await click(button("Save schedule"));
    expect(calls.filter((c) => c.url.pathname.endsWith("/auth/step-up"))).toHaveLength(1);
    expect(post("/reports/schedules")).toHaveLength(2);
    expect(document.querySelector('[role="dialog"]')).toBeNull();
  });

  it("lists every problem next to nothing saved when the form is empty", async () => {
    await mount(<ReportPage client={client()} />, "/reports/usr-03?preset=recent");
    await click(button("Schedule"));
    await click(button("Save schedule"));
    const alert = document.querySelector('[role="alert"]')!.textContent!;
    expect(alert).toContain("Choose when it runs.");
    expect(alert).toContain("Add at least one recipient.");
    expect(post("/reports/schedules")).toHaveLength(0);
  });

  it("shows a name collision on the name and keeps what was typed", async () => {
    respond = ({ method, path }) =>
      path === "/reports/schedules" && method === "POST"
        ? problem(400, "Name taken", "name_taken")
        : undefined;
    await mount(<ReportPage client={client()} />, "/reports/usr-03?preset=recent");
    await openAndFill("a@lab.test");
    await click(button("Save schedule"));
    expect(text()).toContain("You already have a schedule with this name.");
    expect(field("Recipients")).toBeTruthy();
    expect(text()).toContain("a@lab.test");
  });
});

function radioLike(match: RegExp): Element {
  const l = find<HTMLLabelElement>("label", match);
  if (!l) throw new Error(`no checkbox ${String(match)}`);
  return (l.querySelector("input") ?? document.getElementById(l.htmlFor))!;
}

describe("the schedules list and detail", () => {
  const failing = schedule({
    id: "55555555-5555-4555-8555-555555555555",
    name: "Three recipients",
    lastRun: { runId: RUN_ID, outcome: "partly_failed", startedAt: "2026-11-01T07:00:00Z" },
    recipients: [
      {
        kind: "email",
        address: "ok@lab.test",
        external: false,
        formats: ["csv"],
        delivery: delivery("sent"),
      },
      {
        kind: "email",
        address: "later@lab.test",
        external: false,
        formats: ["csv"],
        delivery: delivery("queued"),
      },
      {
        kind: "email",
        address: "ext@partner.test",
        external: true,
        formats: ["csv"],
        delivery: delivery("failed", "external_not_permitted"),
      },
    ],
  });
  const pausedOwner = schedule({
    id: "66666666-6666-4666-8666-666666666666",
    name: "Owner gone",
    state: "paused",
    pausedReason: "owner_disabled",
    nextRunAt: null,
  });
  const quiet = schedule({
    id: "77777777-7777-4777-8777-777777777777",
    name: "Quiet one",
    notifyOnlyIfData: true,
    lastRun: { runId: RUN_ID, outcome: "nothing_to_send", startedAt: "2026-11-01T07:00:00Z" },
  });
  const list = (items: unknown[], next: string | null = null) =>
    json(200, { items, page: { nextCursor: next } });

  it("shows an honest empty state with the next action", async () => {
    respond = ({ path }) => (path === "/reports/schedules" ? list([]) : undefined);
    await mount(<SchedulesPage client={client()} />, "/reports/schedules");
    expect(text()).toContain("No schedules yet");
    expect(find("a", "Browse reports")).toBeDefined();
  });

  it("shows a failed load with a retry that asks again", async () => {
    let ok = false;
    respond = ({ path }) =>
      path === "/reports/schedules" ? (ok ? list([schedule()]) : problem(500, "boom")) : undefined;
    await mount(<SchedulesPage client={client()} />, "/reports/schedules");
    expect(text()).toContain("The request failed");
    ok = true;
    await click(button("Try again"));
    expect(text()).toContain("Monthly inactive");
  });

  it("filters to what needs attention and to paused, from the address", async () => {
    respond = ({ path }) =>
      path === "/reports/schedules" ? list([schedule(), failing, pausedOwner, quiet]) : undefined;
    await mount(<SchedulesPage client={client()} />, "/reports/schedules?show=attention");
    expect(text()).toContain("Three recipients");
    expect(text()).toContain("Owner gone");
    expect(text()).not.toContain("Monthly inactive");
    expect(text()).toContain("1 failed");
    await mount(<SchedulesPage client={client()} />, "/reports/schedules?show=paused");
    expect(text()).toContain("Owner gone");
    expect(text()).not.toContain("Three recipients");
  });

  it("opens a schedule with each recipient's own delivery state and reason", async () => {
    respond = ({ path }) =>
      path === `/reports/schedules/${failing.id}`
        ? json(200, failing)
        : path === "/reports/schedules"
          ? list([failing])
          : undefined;
    await mount(<SchedulesPage client={client()} />, `/reports/schedules/${failing.id}`);
    const rows = [...document.querySelectorAll(".rp-recipients tbody tr")].map(
      (r) => r.textContent!,
    );
    expect(rows).toHaveLength(3);
    expect(rows[0]).toContain("ok@lab.test");
    expect(rows[0]).toContain("Sent");
    expect(rows[1]).toContain("Queued");
    expect(rows[2]).toContain("ext@partner.test");
    expect(rows[2]).toContain("Failed, retrying");
    expect(rows[2]).toContain("Owner lacks external delivery permission");
    expect(text()).toContain("1 of 3 recipients failed. The others were delivered.");
  });

  it("names the report in the list and the detail, not its id", async () => {
    respond = ({ path }) =>
      path === `/reports/schedules/${quiet.id}`
        ? json(200, quiet)
        : path === "/reports/schedules"
          ? list([quiet, failing])
          : undefined;
    await mount(<SchedulesPage client={client()} />, `/reports/schedules/${quiet.id}`);
    expect(find("a", "Logon activity")?.getAttribute("href")).toBe("/reports/usr-03?preset=recent");
    expect(text()).not.toContain("usr-03");
    const asked = calls.filter((c) => c.url.pathname.endsWith("/reports/definitions/usr-03"));
    expect(asked.length).toBeLessThanOrEqual(2); // the list once and the detail once
  });

  it("falls back to the report id when the name cannot be read", async () => {
    const gone = schedule({ definitionId: "usr-99" });
    respond = ({ path }) => (path === "/reports/schedules" ? list([gone]) : undefined);
    await mount(<SchedulesPage client={client()} />, "/reports/schedules");
    expect(text()).toContain("usr-99");
  });

  it.each([
    ["queued", "Queued, not all sent yet"],
    ["sent", "Sent · started"],
  ])("words the last run by its deliveries (%s)", async (state, words) => {
    const s = schedule({
      recipients: [
        {
          kind: "email",
          address: "a@lab.test",
          external: false,
          formats: ["csv"],
          delivery: delivery(state),
        },
      ],
    });
    respond = ({ path }) =>
      path === `/reports/schedules/${s.id}`
        ? json(200, s)
        : path === "/reports/schedules"
          ? list([s])
          : undefined;
    await mount(<SchedulesPage client={client()} />, `/reports/schedules/${s.id}`);
    expect(text()).toContain(words);
    if (state === "queued") expect(text()).not.toContain("Sent · started");
  });

  it("says why a schedule is paused and that nothing is sent", async () => {
    respond = ({ path }) =>
      path === `/reports/schedules/${pausedOwner.id}`
        ? json(200, pausedOwner)
        : path === "/reports/schedules"
          ? list([pausedOwner])
          : undefined;
    await mount(<SchedulesPage client={client()} />, `/reports/schedules/${pausedOwner.id}`);
    expect(text()).toContain("Paused: the owner’s account is disabled.");
    expect(text()).toContain(
      "Nothing is sent until someone with “manage all schedules” reassigns it",
    );
  });

  it("says a run with no rows sent nothing when only-if-data is on", async () => {
    respond = ({ path }) =>
      path === `/reports/schedules/${quiet.id}`
        ? json(200, quiet)
        : path === "/reports/schedules"
          ? list([quiet])
          : undefined;
    await mount(<SchedulesPage client={client()} />, `/reports/schedules/${quiet.id}`);
    expect(text()).toContain(
      "Nothing queued: “Only send if there is data” is on and the last run had 0 rows.",
    );
  });

  it("bulk Pause names how many change and how many are skipped, then pauses only the active ones", async () => {
    respond = ({ method, path }) => {
      if (path === "/reports/schedules" && method === "GET")
        return list([schedule(), failing, pausedOwner]);
      if (path.endsWith("/pause") && method === "POST")
        return json(200, schedule({ state: "paused" }));
      return undefined;
    };
    await mount(<SchedulesPage client={client()} />, "/reports/schedules");
    const boxes = [...document.querySelectorAll<HTMLInputElement>('tbody input[type="checkbox"]')];
    expect(boxes).toHaveLength(3);
    for (const b of boxes) await click(b);
    expect(text()).toContain("3 selected");
    await click(button("Pause"));
    expect(text()).toContain("Pause 2 active schedules?");
    expect(text()).toContain("1 already paused or not yours: skipped.");
    await click(button("Pause them"));
    const paused = calls.filter((c) => c.method === "POST" && c.url.pathname.endsWith("/pause"));
    expect(paused.map((c) => c.url.pathname.split("/").at(-2))).toEqual([
      schedule().id,
      failing.id,
    ]);
    expect(text()).toContain("2 paused.");
  });

  it("bulk Resume carries the confirmation of every external recipient and names the ones that failed", async () => {
    const a = schedule({
      id: "88888888-8888-4888-8888-888888888888",
      name: "A",
      state: "paused",
      pausedReason: "by_user",
      recipients: failing.recipients,
    });
    const b = schedule({
      id: "99999999-9999-4999-8999-999999999999",
      name: "B",
      state: "paused",
      pausedReason: "by_user",
    });
    respond = ({ method, path, body }) => {
      if (path === "/reports/schedules" && method === "GET") return list([a, b]);
      if (path === `/reports/schedules/${a.id}/resume`) return json(200, { ...a, state: "active" });
      if (path === `/reports/schedules/${b.id}/resume`) {
        expect(body).toEqual({ confirmedExternal: [] });
        return json(403, {
          type: "about:blank",
          title: "Forbidden",
          status: 403,
          code: "not_owner",
        });
      }
      return undefined;
    };
    await mount(<SchedulesPage client={client()} />, "/reports/schedules");
    for (const x of document.querySelectorAll<HTMLInputElement>('tbody input[type="checkbox"]'))
      await click(x);
    await click(button("Resume"));
    expect(text()).toContain("Data leaves your organisation: ext@partner.test. I confirm.");
    await click(button("Resume them"));
    expect(text()).toContain("Tick the box to confirm data leaves your organisation.");
    expect(calls.filter((c) => c.url.pathname.endsWith("/resume"))).toHaveLength(0);
    await click(radioLike(/Data leaves your organisation/));
    await click(button("Resume them"));
    const first = calls.find(
      (c) => c.url.pathname === `${API_BASE_URL}/reports/schedules/${a.id}/resume`,
    )!;
    expect(JSON.parse(first.body)).toEqual({ confirmedExternal: ["ext@partner.test"] });
    expect(text()).toContain("1 resumed.");
    expect(text()).toContain("B: Only the owner can resume a schedule.");
  });
});

describe("run details", () => {
  it("shows the run and the file, and deletes the file only after the exact confirmation", async () => {
    respond = ({ method, path }) => {
      if (path === `/reports/runs/${RUN_ID}`) return json(200, run);
      if (path === `/reports/exports/${EXPORT_ID}` && method === "GET")
        return json(200, exportRecord());
      if (path === `/reports/exports/${EXPORT_ID}` && method === "DELETE")
        return new Response(null, { status: 204 });
      return undefined;
    };
    await mount(
      <RunDetailsPage client={client()} definitionId="usr-03" runId={RUN_ID} />,
      `/reports/usr-03/runs/${RUN_ID}?export=${EXPORT_ID}`,
    );
    expect(text()).toContain("logon-activity-recent-20261031-0942Z.csv");
    expect(text()).toContain("abcdef0123456789");
    await click(button("Delete file"));
    expect(text()).toContain("Delete logon-activity-recent-20261031-0942Z.csv?");
    expect(calls.filter((c) => c.method === "DELETE")).toHaveLength(0);
    await click(button("Delete the file"));
    expect(calls.filter((c) => c.method === "DELETE")).toHaveLength(1);
    expect(text()).toContain("File deleted.");
    expect(find("a", "Download")).toBeUndefined();
  });

  it("keeps the file and says so when the delete fails", async () => {
    respond = ({ method, path }) => {
      if (path === `/reports/runs/${RUN_ID}`) return json(200, run);
      if (path === `/reports/exports/${EXPORT_ID}` && method === "GET")
        return json(200, exportRecord());
      if (path === `/reports/exports/${EXPORT_ID}` && method === "DELETE")
        return problem(404, "gone");
      return undefined;
    };
    await mount(
      <RunDetailsPage client={client()} definitionId="usr-03" runId={RUN_ID} />,
      `/reports/usr-03/runs/${RUN_ID}?export=${EXPORT_ID}`,
    );
    await click(button("Delete file"));
    await click(button("Delete the file"));
    expect(text()).toContain("The file was not deleted.");
    expect(find("a", "Download")).toBeDefined();
  });
});
