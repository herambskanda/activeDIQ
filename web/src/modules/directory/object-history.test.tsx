// @vitest-environment jsdom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { API_BASE_URL, createApiClient } from "../../api/client";
import { HISTORY_FILTER_DEBOUNCE_MS } from "./object-history-model";
import { ObjectPage } from "./object-page";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

// Fixtures live in tests only (CLAUDE.md rule 6).
const GUID = "3f9c1e52-7a4b-4d0e-9b1a-0c5e8d2a6f10";
const CONN = "0b6f2c9e-18a4-4d73-8e5a-7c3d9f1e2a64";
const DN = "CN=Pat Example,OU=Staff,DC=corp,DC=example,DC=test";
const NEW_DN = "CN=Pat Example,OU=Sales,DC=corp,DC=example,DC=test";

const pat = {
  objectGuid: GUID,
  kind: "user",
  connection: { id: CONN, name: "corp.example.test" },
  state: "live",
  displayName: "Pat Example",
  name: "Pat Example",
  dn: DN,
  enabled: true,
};
const change = (n: number, over: Record<string, unknown> = {}) => ({
  changeId: `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`,
  source: "change",
  changeKind: "edited",
  attributesChanged: ["title"],
  observedAt: "2026-11-14T10:42:00Z",
  actor: { kind: "notRecorded" },
  dn: null,
  membersAdded: 0,
  membersRemoved: 0,
  membersAddedOutOfScope: 0,
  membersRemovedOutOfScope: 0,
  ...over,
});
const page = (items: unknown[], nextCursor: string | null = null) => ({
  object: { kind: "user", state: "live", name: "Pat Example", dn: DN },
  items,
  nextCursor,
  retention: { policy: "sinceFirstSync", since: "2026-10-02T08:00:00Z" },
});

interface Call {
  url: URL;
}
let calls: Call[];
let respondHistory: (call: Call) => Response;
let container: HTMLElement;
let root: Root;

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
const historyCalls = () => calls.filter((c) => c.url.pathname.endsWith("/history"));
const client = () =>
  createApiClient({
    baseUrl: "http://localhost/api/v1",
    fetch: async (req) => {
      const call = { url: new URL(req.url) };
      calls.push(call);
      return call.url.pathname.endsWith("/history") ? respondHistory(call) : json(200, pat);
    },
  });
async function mount(path: string) {
  window.history.replaceState(null, "", path);
  await act(async () => {
    root.render(<ObjectPage client={client()} />);
  });
}
const text = () => container.textContent ?? "";
const button = (name: string) =>
  [...container.querySelectorAll("button")].find((b) => b.textContent === name);
async function click(el: Element | undefined) {
  if (el === undefined) throw new Error("no such control");
  await act(async () => {
    el.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true, button: 0 }));
  });
}
async function type(label: string, value: string) {
  const input = container.querySelector<HTMLInputElement>(`input[type="search"]`);
  if (input === null) throw new Error(`no ${label} box`);
  const set = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;
  await act(async () => {
    set?.call(input, value);
    input.dispatchEvent(new Event("input", { bubbles: true }));
  });
}

beforeEach(() => {
  vi.useFakeTimers();
  calls = [];
  respondHistory = () => json(200, page([]));
  container = document.createElement("div");
  document.body.append(container);
  root = createRoot(container);
});
afterEach(async () => {
  await act(async () => root.unmount());
  container.remove();
  vi.useRealTimers();
});

describe("History tab", () => {
  it("lists the changes with the wording: attributes, the one DN, who and when", async () => {
    respondHistory = () =>
      json(
        200,
        page([
          change(1, { changeKind: "moved", attributesChanged: [], dn: NEW_DN }),
          change(2, {
            attributesChanged: ["title", "department"],
            actor: { kind: "activediq", principal: "CORP\\operator" },
          }),
        ]),
      );
    await mount(`/directory/users/${GUID}?tab=history`);
    const req = historyCalls()[0];
    expect(req?.url.pathname).toBe(`${API_BASE_URL}/directory/objects/users/${GUID}/history`);
    expect(req?.url.searchParams.get("limit")).toBe("50");
    expect(req?.url.searchParams.get("connection")).toBe(CONN);
    expect(text()).toContain(`Moved to ${NEW_DN}`);
    expect(text()).toContain("Edited: title, department");
    expect(text()).toContain("via activeDIQ by CORP\\operator");
    expect(text()).toContain("who: not recorded (needs DC event collection, M3)");
    expect(text()).toContain("History is kept from the first sync of this domain");
    expect(container.querySelectorAll(".hist-list li")).toHaveLength(2);
  });

  it("reads a moved or renamed row whose DN the server withheld as just Moved or Renamed", async () => {
    respondHistory = () =>
      json(
        200,
        page([
          change(1, { changeKind: "moved", attributesChanged: [], dn: null }),
          change(2, { changeKind: "renamed", attributesChanged: [], dn: null }),
        ]),
      );
    await mount(`/directory/users/${GUID}?tab=history`);
    const headlines = [...container.querySelectorAll(".hist-entry__what")].map(
      (e) => e.textContent,
    );
    expect(headlines).toEqual(["Moved", "Renamed"]);
  });

  it("says how many group members were added and removed, and how many are not shown", async () => {
    respondHistory = () =>
      json(
        200,
        page([change(1, { membersAdded: 2, membersAddedOutOfScope: 1, membersRemoved: 1 })]),
      );
    await mount(`/directory/users/${GUID}?tab=history`);
    expect(text()).toContain("Group changed: 3 members added, 1 removed (1 not shown)");
  });

  it("pages older changes by the cursor, appends them, and drops the button at the end", async () => {
    respondHistory = (c) =>
      c.url.searchParams.get("cursor") === "c1"
        ? json(200, page([change(3, { attributesChanged: ["mail"] })]))
        : json(200, page([change(1), change(2)], "c1"));
    await mount(`/directory/users/${GUID}?tab=history`);
    expect(container.querySelectorAll(".hist-list li")).toHaveLength(2);
    await click(button("Load older changes"));
    expect(container.querySelectorAll(".hist-list li")).toHaveLength(3);
    expect(document.activeElement).toBe(container.querySelector(".hist-list"));
    expect(historyCalls().at(-1)?.url.searchParams.get("cursor")).toBe("c1");
    expect(button("Load older changes")).toBeUndefined();
  });

  it("keeps the rows and offers the button again when an older page fails", async () => {
    respondHistory = (c) =>
      c.url.searchParams.get("cursor") === "c1"
        ? json(503, { type: "about:blank", title: "t", status: 503, traceId: "trace-9" })
        : json(200, page([change(1)], "c1"));
    await mount(`/directory/users/${GUID}?tab=history`);
    await click(button("Load older changes"));
    expect(container.querySelectorAll(".hist-list li")).toHaveLength(1);
    expect(text()).toContain("trace-9");
    expect(button("Load older changes")).toBeDefined();
  });

  it("keeps the Load older button focusable while the page loads", async () => {
    respondHistory = (c) =>
      c.url.searchParams.get("cursor") === "c1"
        ? (new Promise<Response>(() => {}) as unknown as Response)
        : json(200, page([change(1)], "c1"));
    await mount(`/directory/users/${GUID}?tab=history`);
    await click(button("Load older changes"));
    const busy = button("Loading older changes");
    expect(busy?.getAttribute("aria-disabled")).toBe("true");
    expect(busy?.hasAttribute("disabled")).toBe(false);
    await click(busy);
    expect(historyCalls()).toHaveLength(2);
  });

  it("asks the server to filter: typed text after a pause, and the type facet, both in the address", async () => {
    await mount(`/directory/users/${GUID}?tab=history`);
    await type("filter", "department");
    expect(historyCalls()).toHaveLength(1); // typing alone asks nothing until the pause
    await act(async () => {
      vi.advanceTimersByTime(HISTORY_FILTER_DEBOUNCE_MS);
    });
    expect(window.location.search).toContain("hq=department");
    expect(historyCalls().at(-1)?.url.searchParams.get("q")).toBe("department");
    const select = container.querySelector<HTMLSelectElement>("select");
    await act(async () => {
      if (select === null) throw new Error("no type facet");
      select.value = "moved";
      select.dispatchEvent(new Event("change", { bubbles: true }));
    });
    expect(window.location.search).toContain("htype=moved");
    expect(historyCalls().at(-1)?.url.searchParams.getAll("changeKind")).toEqual(["moved"]);
  });

  it("reads the filter and facet from the address so a link reproduces the view", async () => {
    await mount(`/directory/users/${GUID}?tab=history&hq=title&htype=edited`);
    const last = historyCalls().at(-1)?.url.searchParams;
    expect(last?.get("q")).toBe("title");
    expect(last?.getAll("changeKind")).toEqual(["edited"]);
    expect(container.querySelector<HTMLInputElement>('input[type="search"]')?.value).toBe("title");
  });

  it("empty with no filter explains the retention; empty with a filter says no match and Clear filters works", async () => {
    await mount(`/directory/users/${GUID}?tab=history`);
    expect(text()).toContain("No changes recorded since the first sync of this domain.");
    expect(button("Clear filters")).toBeUndefined();
    await mount(`/directory/users/${GUID}?tab=history&hq=zzz`);
    expect(text()).toContain("No changes match");
    await click(button("Clear filters"));
    expect(document.activeElement).toBe(container.querySelector('input[type="search"]'));
    expect(window.location.search).not.toContain("hq=");
    expect(text()).toContain("No changes recorded since the first sync");
  });

  it("an error shows the trace ID and Try again asks again", async () => {
    respondHistory = () =>
      json(503, { type: "about:blank", title: "t", status: 503, traceId: "trace-1" });
    await mount(`/directory/users/${GUID}?tab=history`);
    expect(text()).toContain("trace-1");
    const before = historyCalls().length;
    respondHistory = () => json(200, page([change(1)]));
    await click(button("Try again"));
    expect(historyCalls().length).toBe(before + 1);
    expect(container.querySelectorAll(".hist-list li")).toHaveLength(1);
  });

  it("a permission refusal says so and offers no retry", async () => {
    respondHistory = () => json(403, { type: "about:blank", title: "t", status: 403 });
    await mount(`/directory/users/${GUID}?tab=history`);
    expect(text()).toContain("directory.read");
    expect(button("Try again")).toBeUndefined();
  });
});

describe("Recent changes on the Overview", () => {
  it("shows the newest five and View all history opens the tab", async () => {
    respondHistory = () => json(200, page([change(1), change(2)], "more"));
    await mount(`/directory/users/${GUID}`);
    expect(historyCalls()[0]?.url.searchParams.get("limit")).toBe("5");
    expect(text()).toContain("Recent changes");
    expect(container.querySelectorAll(".hist-list li")).toHaveLength(2);
    await click(button("View all history"));
    expect(window.location.search).toBe(`?tab=history`);
    expect(historyCalls().at(-1)?.url.searchParams.get("limit")).toBe("50");
  });

  it("hides View all history when there is nothing older, and says so when empty", async () => {
    await mount(`/directory/users/${GUID}`);
    expect(text()).toContain("No changes recorded since the first sync");
    expect(button("View all history")).toBeUndefined();
  });
});
