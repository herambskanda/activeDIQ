// @vitest-environment jsdom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { API_BASE_URL, createApiClient } from "../../api/client";
import { collectContributions } from "../../app/modules";
import { directoryModule } from ".";
import { OBJECT_LOADING_DELAY_MS, ObjectPage } from "./object-page";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

// Fixtures live in tests only (CLAUDE.md rule 6).
const GUID = "3f9c1e52-7a4b-4d0e-9b1a-0c5e8d2a6f10";
const OTHER = "9a1b2c3d-0000-4000-8000-000000000002";
const CONN = "0b6f2c9e-18a4-4d73-8e5a-7c3d9f1e2a64";
const DN = "CN=Pat Example,OU=Staff,DC=corp,DC=example,DC=test";

const pat = (over: Record<string, unknown> = {}) => ({
  objectGuid: GUID,
  kind: "user",
  connection: { id: CONN, name: "corp.example.test" },
  state: "live",
  displayName: "Pat Example",
  name: "Pat Example",
  samAccountName: "pexample",
  upn: "pexample@corp.example.test",
  mail: "pat.example@corp.example.test",
  dn: DN,
  enabled: true,
  locked: false,
  parentName: "Staff",
  title: "Analyst",
  department: "Finance",
  passwordExpiresAt: "2026-12-19T00:00:00Z",
  lastSyncedAt: "2026-12-09T09:11:04Z",
  asOf: "2026-12-09T09:11:04Z",
  ...over,
});

interface Call {
  url: URL;
  method: string;
}
let calls: Call[];
let respond: (call: Call) => Response | Promise<Response>;
// The Overview also reads Recent changes; it answers an empty history unless a test says otherwise.
let respondHistory: (call: Call) => Response | Promise<Response>;
const emptyHistory = () =>
  json(200, {
    object: { kind: "user", state: "live", name: "Pat Example", dn: DN },
    items: [],
    nextCursor: null,
    retention: { policy: "sinceFirstSync", since: "2026-10-02T08:00:00Z" },
  });
let container: HTMLElement;
let root: Root;

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
const problem = (status: number, extra: Record<string, unknown> = {}) =>
  json(status, { type: "about:blank", title: "t", status, traceId: "trace-1", ...extra });

const client = () =>
  createApiClient({
    baseUrl: "http://localhost/api/v1",
    fetch: async (req) => {
      const call = { url: new URL(req.url), method: req.method };
      calls.push(call);
      return call.url.pathname.endsWith("/history") ? respondHistory(call) : respond(call);
    },
  });

async function mount(path: string) {
  window.history.replaceState(null, "", path);
  await act(async () => {
    root.render(<ObjectPage client={client()} />);
  });
}
const objectCalls = () => calls.filter((c) => !c.url.pathname.endsWith("/history"));
const text = () => container.textContent ?? "";
function button(name: string): HTMLButtonElement {
  const found = [...container.querySelectorAll("button")].find((b) => b.textContent === name);
  if (!found) throw new Error(`no button "${name}"`);
  return found;
}
const hasButton = (name: string) =>
  [...container.querySelectorAll("button")].some((b) => b.textContent === name);
async function click(el: Element) {
  await act(async () => {
    el.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true, button: 0 }));
  });
}
const tab = (name: string) =>
  [...container.querySelectorAll<HTMLElement>('[role="tab"]')].find((x) => x.textContent === name);

beforeEach(() => {
  vi.useFakeTimers();
  calls = [];
  respond = () => json(200, pat());
  respondHistory = emptyHistory;
  container = document.createElement("div");
  document.body.append(container);
  root = createRoot(container);
});
afterEach(async () => {
  await act(async () => root.unmount());
  container.remove();
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe("ObjectPage", () => {
  it("reads the object named by the address, with the connection when the address has one", async () => {
    await mount(`/directory/users/${GUID}?connection=${CONN}`);
    expect(objectCalls()).toHaveLength(1);
    expect(calls[0]?.method).toBe("GET");
    expect(calls[0]?.url.pathname).toBe(`${API_BASE_URL}/directory/objects/users/${GUID}`);
    expect(calls[0]?.url.searchParams.get("connection")).toBe(CONN);
  });

  it("shows the header from stored fields: name, kind line, status chips, DN, breadcrumb", async () => {
    await mount(`/directory/users/${GUID}`);
    expect(container.querySelector("h1 .obj-title__name")?.textContent).toBe("Pat Example");
    expect(text()).toContain("User");
    expect(text()).toContain("pexample");
    expect(text()).toContain(DN);
    expect(text()).toContain("Enabled");
    expect(container.querySelector(".obj-chips")?.textContent).toBe("Enabled"); // not locked: no chip
    const crumb = container.querySelector('nav[aria-label="Breadcrumb"]');
    expect(crumb?.textContent).toContain("Users");
    expect(crumb?.querySelector('[aria-current="page"]')?.textContent).toBe("Pat Example");
    expect(container.querySelector("title")).toBeNull();
  });

  it("shows a Locked chip only when the server says locked, and Disabled for a disabled account", async () => {
    respond = () => json(200, pat({ locked: true, enabled: false }));
    await mount(`/directory/users/${GUID}`);
    expect(container.querySelector(".obj-chips")?.textContent).toContain("Locked");
    expect(container.querySelector(".obj-chips")?.textContent).toContain("Disabled");
  });

  it("offers the built tabs only: Overview, Attributes and History", async () => {
    await mount(`/directory/users/${GUID}`);
    const names = [...container.querySelectorAll('[role="tab"]')].map((x) => x.textContent);
    expect(names).toEqual(["Overview", "Attributes", "History"]);
  });

  it("Overview shows each stored fact and says Not set for the rest", async () => {
    await mount(`/directory/users/${GUID}`);
    for (const s of [
      "Analyst",
      "Finance",
      "Staff",
      "corp.example.test",
      "pat.example@corp.example.test",
    ]) {
      expect(text()).toContain(s);
    }
    expect(text()).toContain("Not set"); // company, manager, account expiry
    expect(text()).not.toMatch(/Tier 0|Protected|Office|SID/);
  });

  it("Attributes opens from the tab, is kept in the address, and reads from the same answer", async () => {
    await mount(`/directory/users/${GUID}`);
    await click(tab("Attributes") as HTMLElement);
    expect(window.location.search).toBe("?tab=attributes");
    expect(tab("Attributes")?.getAttribute("aria-selected")).toBe("true");
    expect(text()).toContain("Stored in activeDIQ at the last sync");
    expect(text()).toContain(GUID);
    expect(objectCalls()).toHaveLength(1);
  });

  it("opens on the Attributes tab when the address says so, and keeps the connection in the address", async () => {
    await mount(`/directory/users/${GUID}?connection=${CONN}&tab=attributes`);
    expect(tab("Attributes")?.getAttribute("aria-selected")).toBe("true");
    await click(tab("Overview") as HTMLElement);
    expect(new URLSearchParams(window.location.search).get("connection")).toBe(CONN);
  });

  it("Copy writes the DN to the clipboard and says Copied, then goes back", async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    vi.stubGlobal("navigator", { ...navigator, clipboard: { writeText } });
    await mount(`/directory/users/${GUID}`);
    await click(container.querySelector(`button[aria-label="Copy distinguished name"]`) as Element);
    expect(writeText).toHaveBeenCalledWith(DN);
    expect(text()).toContain("Copied");
    await act(async () => {
      await vi.advanceTimersByTimeAsync(2100);
    });
    expect(text()).not.toContain("Copied");
  });

  it("says so when the sync has not read a status, never guessing", async () => {
    respond = () => json(200, pat({ enabled: undefined, locked: null }));
    await mount(`/directory/users/${GUID}`);
    expect(text()).toContain("Not known");
    expect(text()).not.toContain("Disabled");
  });

  it("shows the ambiguity line when the server says so", async () => {
    respond = () => json(200, pat({ ambiguous: true }));
    await mount(`/directory/users/${GUID}`);
    expect(text()).toContain("exists in more than one connection");
  });

  it("shows the Stale banner with the connection and the last sync, from asOf and stale", async () => {
    respond = () => json(200, pat({ stale: { connections: ["corp.example.test"] } }));
    await mount(`/directory/users/${GUID}`);
    const banner = container.querySelector(".diq-banner");
    expect(banner?.textContent).toContain("corp.example.test");
    expect(banner?.textContent).toContain("unreachable");
    expect(banner?.textContent).toMatch(/last sync \(.+\)/);
  });

  it("shows one banner: deleted outranks stale, and Attributes says they are not retained", async () => {
    respond = () =>
      json(200, pat({ state: "deleted", stale: { connections: ["corp.example.test"] } }));
    await mount(`/directory/users/${GUID}`);
    expect(container.querySelectorAll(".diq-banner")).toHaveLength(1);
    expect(text()).toContain("Deleted in the directory");
    expect(text()).toContain("Deleted"); // chip
    await click(tab("Attributes") as HTMLElement);
    expect(text()).toContain("Attributes are not retained after deletion");
  });

  it("shows the SID under More identifiers and in Attributes, and no SID row without one", async () => {
    const sid = "S-1-5-21-1-2-3-2001";
    respond = () => json(200, pat({ sid }));
    await mount(`/directory/users/${GUID}`);
    expect(container.querySelector(".obj-more")?.textContent).toContain(sid);
    await click(tab("Attributes") as HTMLElement);
    expect(container.querySelector('[role="tabpanel"]:not([hidden])')?.textContent).toContain(sid);
    await act(async () => root.unmount());
    root = createRoot(container);
    respond = () => json(200, pat());
    await mount(`/directory/users/${GUID}`);
    expect(container.querySelector(".obj-more")?.textContent).not.toContain("SID");
  });

  it("a deleted object's Overview shows no attribute it no longer has", async () => {
    respond = () => json(200, pat({ state: "deleted" }));
    await mount(`/directory/users/${GUID}`);
    expect(text()).toContain("Last synced");
    expect(text()).not.toContain("Not known");
    expect(text()).not.toContain("Sign-in and password");
  });

  it("shows the header skeleton only after 300 ms, then the object", async () => {
    let release: (r: Response) => void = () => {};
    respond = () => new Promise<Response>((r) => (release = r));
    await mount(`/directory/users/${GUID}`);
    expect(container.querySelector('[role="status"]')).toBeNull();
    await act(async () => {
      await vi.advanceTimersByTimeAsync(OBJECT_LOADING_DELAY_MS + 1);
    });
    expect(
      container.querySelector('[role="status"][aria-label="Loading the object"]'),
    ).not.toBeNull();
    await act(async () => release(json(200, pat())));
    expect(container.querySelector("h1 .obj-title__name")?.textContent).toBe("Pat Example");
    expect(container.querySelector('[aria-label="Loading the object"]')).toBeNull();
  });

  it("a 404 is one message that does not claim the object exists and offers Back to search", async () => {
    respond = () => problem(404);
    await mount(`/directory/users/${GUID}`);
    expect(text()).toMatch(/not found, or you do not have access/i);
    expect(text()).not.toContain(GUID);
    expect(container.querySelector("[role=tablist]")).toBeNull();
    await click(button("Back to search"));
    expect(window.location.pathname).toBe("/search");
  });

  it("an address that is not a GUID is the same not-found message and sends nothing", async () => {
    await mount("/directory/users/CN=Pat,DC=x");
    expect(text()).toMatch(/not found, or you do not have access/i);
    expect(calls).toHaveLength(0);
  });

  it("errors show the problem's trace ID and Try again asks again, and the other statuses say their own thing", async () => {
    respond = () => problem(503);
    await mount(`/directory/users/${GUID}`);
    expect(text()).toContain("The object could not be loaded");
    expect(text()).toContain("trace-1");
    respond = () => json(200, pat());
    await click(button("Try again"));
    expect(objectCalls()).toHaveLength(2);
    expect(container.querySelector("h1 .obj-title__name")?.textContent).toBe("Pat Example");
  });

  it("403 says what permission is missing, 401 offers Sign in, 429 offers Try again, a dropped connection says unreachable", async () => {
    respond = () => problem(403);
    await mount(`/directory/users/${GUID}`);
    expect(text()).toContain("directory.read");
    expect(hasButton("Try again")).toBe(false);
    respond = () => problem(401);
    await act(async () => root.unmount());
    root = createRoot(container);
    await mount(`/directory/users/${GUID}`);
    expect(hasButton("Sign in")).toBe(true);
    respond = () => problem(429);
    await act(async () => root.unmount());
    root = createRoot(container);
    await mount(`/directory/users/${GUID}`);
    expect(hasButton("Try again")).toBe(true);
    respond = () => Promise.reject(new TypeError("fetch failed"));
    await act(async () => root.unmount());
    root = createRoot(container);
    await mount(`/directory/users/${GUID}`);
    expect(text()).toContain("Can't reach the server");
  });

  it("an answer that is not an object is an error, not an empty page", async () => {
    respond = () => json(200, { hello: "world" });
    await mount(`/directory/users/${GUID}`);
    expect(text()).toContain("The object could not be loaded");
    expect(container.querySelector("h1")).toBeNull();
  });

  it("moving to another object never shows the previous one", async () => {
    await mount(`/directory/users/${GUID}`);
    expect(text()).toContain("Pat Example");
    let release: (r: Response) => void = () => {};
    respond = () => new Promise<Response>((r) => (release = r));
    await act(async () => {
      window.history.pushState(null, "", `/directory/users/${OTHER}`);
      window.dispatchEvent(new PopStateEvent("popstate"));
    });
    expect(text()).not.toContain("Pat Example");
    await act(async () =>
      release(json(200, pat({ objectGuid: OTHER, displayName: "Sam Sample" }))),
    );
    expect(container.querySelector("h1 .obj-title__name")?.textContent).toBe("Sam Sample");
  });

  it("has no control that does nothing: every button is a tab, Copy or a recovery action", async () => {
    await mount(`/directory/users/${GUID}`);
    const labels = [...container.querySelectorAll("button")].map(
      (b) => b.getAttribute("role") ?? b.getAttribute("aria-label") ?? b.textContent,
    );
    for (const l of labels) expect(l, String(l)).toMatch(/^(tab|Copy .+)$/);
  });
});

describe("directory module routes", () => {
  it("registers the object page under /directory/users/*", () => {
    const got = collectContributions([directoryModule]);
    expect(got.routes.map((r) => r.path)).toContain("/directory/users/*");
    expect(got.routes.map((r) => r.path)).toContain("/directory/users");
  });
});
