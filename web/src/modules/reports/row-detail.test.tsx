// @vitest-environment jsdom
/* eslint-disable @typescript-eslint/no-non-null-assertion -- tests assert on fixtures they just built */
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import type * as Model from "./model";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { API_BASE_URL, createApiClient } from "../../api/client";
import { ReportPage } from "./report-page";

// The pane is switched off in the app until T-2551 (ROW_DETAIL_ENABLED); these tests exercise it with the switch on.
// The pane being absent while it is off is covered in report-pages.test.tsx.
vi.mock("./model", async (importOriginal) => {
  const m = await importOriginal<typeof Model>();
  return {
    ...m,
    ROW_DETAIL_ENABLED: true,
    hasRowDetail: (d: Parameters<typeof m.isChangeHistory>[0]) => m.isChangeHistory(d),
  };
});

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

// Fixtures live in tests only (CLAUDE.md rule 6).
const RUN = "11111111-1111-4111-8111-111111111111";
const G1 = "aaaaaaaa-0000-4000-8000-000000000001";
const G2 = "aaaaaaaa-0000-4000-8000-000000000002";
const col = (id: string, label: string, type = "text") => ({
  id,
  label,
  type,
  sortable: true,
  filterable: true,
  defaultVisible: true,
  choices: [],
  filterOperators: ["equals"],
});
const columns = [col("name", "Name"), col("change_kind", "Change")];
const definition = {
  id: "usr-06",
  version: 1,
  name: "User changes",
  description: "d",
  category: "users",
  dataset: "inventory.object_changes",
  freshnessKind: "synced",
  alsoKnownAs: [],
  columns,
  exportFormats: ["csv"],
  minScheduleIntervalHours: 1,
  perDc: false,
  subjectKind: "none",
  presets: [
    {
      id: "modified",
      name: "Modified",
      meName: null,
      periodDays: 7,
      columns: ["name"],
      filters: [],
    },
  ],
};
const run = {
  id: RUN,
  definitionId: "usr-06",
  definitionVersion: 1,
  presetId: "modified",
  state: "succeeded",
  asOf: "2026-11-04T11:32:00Z",
  createdAt: "2026-11-04T11:32:00Z",
  createdBy: { kind: "user", id: "u" },
  startedAt: "2026-11-04T11:32:00Z",
  finishedAt: "2026-11-04T11:32:02Z",
  expiresAt: null,
  digest: "abc",
  freshness: { state: "synced", label: "Synced", stale: [], thresholdSeconds: 3600 },
  hiddenGroups: [{ id: "auto", label: "automatic updates", count: 3412, locked: true }],
  objectsChecked: 214,
  rowCount: 2,
  scopeApplied: "Domain corp.example",
  parameters: {
    columns: ["name", "change_kind"],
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
  runId: RUN,
  rowCount: 2,
  page: { nextCursor: null },
  columns,
  rows: [
    {
      rowKey: G1,
      cells: [
        { kind: "text", value: "<b>Wei Okafor</b>" },
        { kind: "text", value: "Edited" },
      ],
    },
    {
      rowKey: G2,
      cells: [
        { kind: "text", value: "Staff" },
        { kind: "text", value: "Membership changed" },
      ],
    },
  ],
};
const unknown = { kind: "unknown", reason: "not_recorded" };
const object = (name: string) => ({
  objectGuid: G1,
  name,
  logonName: { kind: "text", value: "wokafor" },
  domain: "corp.example",
  ouPath: { kind: "text", value: "Corp/Sales" },
  dn: { kind: "text", value: "CN=Wei,OU=Sales,DC=corp,DC=example" },
});
const when = {
  changedAt: { kind: "time", value: "2026-11-04T11:09:00Z" },
  basis: "origin",
  observedAt: { kind: "time", value: "2026-11-04T11:32:00Z" },
  gapMinutes: { kind: "integer", value: "23" },
  observationBased: true,
};
const edited = {
  kind: "edited",
  runId: RUN,
  rowKey: G1,
  when,
  valuesRecorded: false,
  attributes: [
    {
      name: "memberOf",
      originAt: { kind: "time", value: "2026-11-04T11:09:00Z" },
      version: { kind: "integer", value: "3" },
    },
    { name: "description", originAt: unknown, version: unknown },
  ],
  object: object("<b>Wei Okafor</b>"),
  actor: { kind: "notRecorded" },
};
const members = (n: number, from: number, next: string | null) => ({
  items: Array.from({ length: n }, (_, i) => ({
    objectGuid: `bbbbbbbb-0000-4000-8000-${String(from + i).padStart(12, "0")}`,
    name: `Member ${from + i}`,
  })),
  page: { nextCursor: next },
});
const membership = (side: string, names: ReturnType<typeof members>) => ({
  kind: "membership",
  runId: RUN,
  rowKey: G2,
  when,
  side,
  addedCount: 1204,
  removedCount: 8,
  addedOutOfScope: 37,
  removedOutOfScope: 0,
  names,
  object: object("Staff"),
  actor: {
    kind: "activediq",
    principal: "ana.kowalska",
    operation: "cccccccc-0000-4000-8000-000000000001",
  },
});

let calls: URL[];
let detail: (rowKey: string, url: URL) => Response;
let container: HTMLElement;
let root: Root;
const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": status >= 400 ? "application/problem+json" : "application/json" },
  });
const client = () =>
  createApiClient({
    baseUrl: "http://localhost/api/v1",
    fetch: async (req) => {
      const url = new URL(req.url);
      calls.push(url);
      const path = url.pathname.replace(API_BASE_URL, "");
      if (path === "/reports/definitions/usr-06") return json(200, definition);
      if (path === "/reports/runs" && req.method === "POST") return json(202, runOverride ?? run);
      if (path === `/reports/runs/${RUN}/rows`) return json(200, rows);
      const m = path.match(/\/rows\/([^/]+)\/detail$/);
      if (m) return detail(m[1]!, url);
      return json(404, { type: "about:blank", title: "nf", status: 404 });
    },
  });
const settle = async () => {
  await act(async () => {
    await vi.advanceTimersByTimeAsync(0);
  });
};
async function mount(path: string) {
  window.history.replaceState(null, "", path);
  await act(async () => {
    root.render(<ReportPage client={client()} />);
  });
  await settle();
  await settle();
}
let runOverride: object | null = null;
const dock = () => container.querySelector("aside.diq-dock");
const button = (name: string | RegExp) => {
  const b = [...container.querySelectorAll("button")].find((x) =>
    typeof name === "string" ? x.textContent === name : name.test(x.textContent ?? ""),
  );
  if (!b) throw new Error(`no button ${String(name)}`);
  return b;
};
const click = async (el: Element) => {
  await act(async () => {
    el.dispatchEvent(new MouseEvent("click", { bubbles: true, button: 0, cancelable: true }));
  });
  await settle();
};

beforeEach(() => {
  vi.useFakeTimers();
  calls = [];
  detail = (key) => json(200, key === G1 ? edited : membership("added", members(60, 1, "c1")));
  container = document.createElement("div");
  document.body.append(container);
  root = createRoot(container);
});
afterEach(() => {
  act(() => root.unmount());
  container.remove();
  vi.useRealTimers();
});

describe("the change-history row detail pane", () => {
  it("is closed until a row is chosen, then opens from the row link and puts ?row= in the URL", async () => {
    await mount("/reports/usr-06?preset=modified");
    expect(dock()).toBeNull();
    expect(calls.some((u) => u.pathname.endsWith("/detail"))).toBe(false);
    const link = [...container.querySelectorAll("a")].find(
      (a) => a.textContent === "<b>Wei Okafor</b>",
    )!;
    expect(link.getAttribute("href")).toContain(`row=${G1}`);
    await click(link);
    expect(window.location.search).toContain(`row=${G1}`);
    expect(dock()).not.toBeNull();
    const t = dock()!.textContent!;
    expect(t).toContain("Attributes changed (2)");
    expect(t).toContain("memberOf");
    expect(t).toContain("DC time, originating");
    expect(t).toContain("23 min between change and observation");
    expect(t).toContain("not recorded by AD");
    expect(t).toContain("CN=Wei,OU=Sales,DC=corp,DC=example");
    expect(t).toContain("Names only");
    // An unknown version or time is said, never blank or 0.
    expect(t).toContain("Not recorded");
    // Directory text is text, never markup.
    expect(dock()!.querySelector("b")).toBeNull();
    expect(dock()!.textContent).toContain("<b>Wei Okafor</b>");
    expect(t).toContain("row 1 of 2");
  });

  it("deep-links by ?row= and the stepper moves to the next row; Close drops ?row=", async () => {
    await mount(`/reports/usr-06?preset=modified&row=${G1}`);
    expect(dock()!.textContent).toContain("Attributes changed (2)");
    await click(button(/Next/));
    expect(window.location.search).toContain(`row=${G2}`);
    expect(dock()!.textContent).toContain("+1,204");
    await click(button("Close details"));
    expect(window.location.search).not.toContain("row=");
    expect(dock()).toBeNull();
  });

  it("pages the member names, counts the out-of-scope ones without naming them, and switches side", async () => {
    detail = (key, url) => {
      if (key === G1) return json(200, edited);
      const side = url.searchParams.get("side") ?? "added";
      if (side === "removed") return json(200, membership("removed", members(3, 900, null)));
      return json(
        200,
        url.searchParams.get("cursor")
          ? membership("added", members(60, 61, null))
          : membership("added", members(60, 1, "c1")),
      );
    };
    await mount(`/reports/usr-06?preset=modified&row=${G2}`);
    const names = () => dock()!.querySelectorAll(".rp-detail__names li").length;
    expect(names()).toBe(60);
    expect(dock()!.textContent).toContain("37 members are outside your scope: counted, not named");
    expect(dock()!.textContent).toContain("Showing 60 of 1,167 added members");
    await click(button(/^Show \d+ more$/));
    expect(names()).toBe(120);
    expect(calls.at(-1)!.searchParams.get("cursor")).toBe("c1");
    expect(() => button(/^Show \d+ more$/)).toThrow();
    await click(button("Removed"));
    expect(names()).toBe(3);
    expect(calls.at(-1)!.searchParams.get("side")).toBe("removed");
  });

  it("shows a typed error with retry and no partial detail, and a calm message for 404", async () => {
    let fail = true;
    detail = () =>
      fail
        ? json(500, { type: "about:blank", title: "boom", status: 500, traceId: "t-123" })
        : json(200, edited);
    await mount(`/reports/usr-06?preset=modified&row=${G1}`);
    expect(dock()!.textContent).toContain("The request failed");
    expect(dock()!.textContent).toContain("t-123");
    expect(dock()!.textContent).not.toContain("Attributes changed");
    fail = false;
    await click(button("Retry"));
    expect(dock()!.textContent).toContain("Attributes changed (2)");

    detail = () => json(404, { type: "about:blank", title: "nf", status: 404 });
    await mount(`/reports/usr-06?preset=modified&row=${G2}`);
    expect(dock()!.textContent).toContain("This change is not available");
    expect(() => button("Retry")).toThrow();
  });

  it("explains a removed row without a restore button, and credential and permission rows without values", async () => {
    const removed = {
      kind: "removed",
      runId: RUN,
      rowKey: G1,
      when,
      deletedAt: { kind: "time", value: "2026-11-04T11:32:00Z" },
      onOrBefore: true,
      state: "removed_restore_unknown",
      restorableUntil: unknown,
      restoreUnknownReason: "deleted_objects_not_readable",
      object: object("Gone User"),
      actor: { kind: "notRecorded" },
    };
    detail = () => json(200, removed);
    await mount(`/reports/usr-06?preset=modified&row=${G1}`);
    const t = dock()!.textContent!;
    expect(t).toContain("Deleted aton or before");
    expect(t).toContain("Removed (restore status unknown)");
    expect(t).toContain("Restorable untilUnknown");
    expect(t).toContain("not proof the tombstone expired");
    expect(t).toContain("last seen by activeDIQ");
    expect(
      [...dock()!.querySelectorAll("button")].some((b) => /restore/i.test(b.textContent ?? "")),
    ).toBe(false);

    detail = () =>
      json(200, {
        kind: "credential",
        runId: RUN,
        rowKey: G1,
        when,
        object: object("Wei"),
        actor: { kind: "notRecorded" },
      });
    await mount(`/reports/usr-06?preset=modified&row=${G1}&sort=name`);
    expect(dock()!.textContent).toContain(
      "A password was changed or reset. No value is ever shown",
    );
  });

  it("an empty change-history run says so and offers a wider period", async () => {
    runOverride = { ...run, rowCount: 0, hiddenGroups: [] };
    try {
      await mount("/reports/usr-06?preset=modified");
      const t = container.textContent!;
      expect(t).toContain("No changes in the last 7 days");
      expect(t).not.toContain("No rows match");
      await click(button("Widen to 30 days"));
      expect(window.location.search).toContain("days=30");
    } finally {
      runOverride = null;
    }
  });
});
