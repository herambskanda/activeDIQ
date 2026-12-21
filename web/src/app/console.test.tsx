// @vitest-environment jsdom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { API_BASE_URL, createApiClient, setCsrfToken } from "../api/client";
import { collectContributions, matchRoute, type NavEntry } from "./modules";
import { webModules } from "./modules.gen";
import { Shell } from "./shell";
import { currentEntry } from "./side-nav";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const json = (status: number, body?: unknown) =>
  new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });

let logoutStatus: number;
let calls: { path: string; method: string; csrf: string | null }[];
let container: HTMLElement;
let root: Root;

const client = () =>
  createApiClient({
    baseUrl: "http://localhost/api/v1",
    fetch: async (req) => {
      const path = new URL(req.url).pathname.replace(API_BASE_URL, "");
      calls.push({ path, method: req.method, csrf: req.headers.get("X-CSRF-Token") });
      if (path === "/auth/csrf") return json(200, { header: "X-CSRF-Token", value: "csrf-1" });
      if (path === "/auth/session")
        return json(200, { permissions: ["reports.run", "notify.settings.read"] });
      if (path === "/account/profile") return json(200, { id: "a-1", displayName: "Ada Byron" });
      if (path === "/auth/logout") {
        return logoutStatus === 204
          ? new Response(null, { status: 204 })
          : json(logoutStatus, { type: "about:blank", title: "boom", status: logoutStatus });
      }
      return json(404, { type: "about:blank", title: "no", status: 404 });
    },
  });

async function mount(path: string) {
  window.history.replaceState(null, "", path);
  await act(async () => root.render(<Shell modules={webModules} client={client()} />));
}
const click = (el: Element | null | undefined) =>
  act(async () => {
    el?.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true, button: 0 }));
  });
const button = (name: string) =>
  [...container.querySelectorAll("button")].find(
    (b) => b.getAttribute("aria-label") === name || b.textContent === name,
  );
const h1 = () => container.querySelector("h1")?.textContent;

beforeEach(() => {
  logoutStatus = 204;
  calls = [];
  setCsrfToken(undefined);
  window.localStorage.setItem("diq.rail", "full");
  container = document.createElement("div");
  document.body.append(container);
  root = createRoot(container);
});
afterEach(async () => {
  await act(async () => root.unmount());
  container.remove();
  window.localStorage.clear();
});

describe("pages not built yet", () => {
  const { routes, nav } = collectContributions(webModules);

  it("registers no route and no menu entry for them", () => {
    for (const path of ["/directory/groups", "/settings/delegation"]) {
      expect(matchRoute(routes, path)).toBeUndefined();
    }
    expect(nav.map((n) => n.label)).not.toContain("Groups");
  });

  it("leaves the object pages under /directory to the directory module", () => {
    expect(matchRoute(routes, "/directory/groups/abc")?.path).toBe("/directory/groups/*");
    expect(matchRoute(routes, "/directory/users/abc")?.path).toBe("/directory/users/*");
  });
});

describe("Home", () => {
  it("links only to built pages the session may use", async () => {
    await mount("/");
    expect(h1()).toBe("Overview");
    const hrefs = [...container.querySelectorAll("main a")].map((a) => a.getAttribute("href"));
    expect([...hrefs].sort()).toEqual(
      [
        "/approvals",
        "/directory/users",
        "/reports",
        "/reports/schedules",
        "/requests",
        "/settings/mail",
      ].sort(),
    );
    expect(container.querySelector("main")?.textContent).not.toContain("Under development");
  });
});

describe("side menu", () => {
  const entry = (route: string): NavEntry => ({ id: route, label: route, route });

  it("marks the entry naming the longest part of the address", () => {
    const entries = ["/", "/reports", "/reports/schedules"].map(entry);
    expect(currentEntry(entries, "/reports/schedules/1")?.route).toBe("/reports/schedules");
    expect(currentEntry(entries, "/reports/usr-01")?.route).toBe("/reports");
    expect(currentEntry(entries, "/nowhere")).toBeUndefined();
  });

  it("opens the section holding the current page; Settings is one link with its own sub-menu", async () => {
    await mount("/directory/users");
    expect(button("Directory")?.getAttribute("aria-expanded")).toBe("true");
    expect(container.querySelector('nav[aria-label="Main"] a[href^="/settings/"]')).not.toBeNull();
    expect(container.querySelector('nav[aria-label="Settings areas"]')).toBeNull();
  });

  it("shows the Settings sub-menu in groups beside a Settings page", async () => {
    await mount("/settings/mail");
    const sub = container.querySelector('nav[aria-label="Settings areas"]');
    expect(sub?.textContent).toContain("Governance");
  });

  it("collapses to icons, remembers it, and opens a section as a flyout", async () => {
    await mount("/");
    await click(button("Collapse sidebar"));
    expect(window.localStorage.getItem("diq.rail")).toBe("min");
    expect(container.querySelector('nav a[href="/directory/users"]')).toBeNull();
    await click(button("Directory"));
    await click(container.querySelector('nav a[href="/directory/users"]'));
    expect(window.location.pathname).toBe("/directory/users");
    expect(container.querySelector('[role="dialog"]')).toBeNull();
  });
});

describe("expandable sections", () => {
  const e = (id: string, section: NonNullable<NavEntry["section"]>, route: string): NavEntry => ({
    id,
    label: id,
    route,
    section,
  });
  it("lists Clean up, Audit and Automation, each as its own section", async () => {
    const mod = {
      id: "t",
      register: (r: { route: (x: unknown) => void; nav: (x: NavEntry) => void }) => {
        for (const [id, section, route] of [
          ["findings", "cleanup", "/clean-up"],
          ["pending", "cleanup", "/clean-up/pending"],
          ["changes", "audit", "/audit/changes"],
          ["policies", "automation", "/automation/policies"],
        ] as const) {
          r.route({ path: route, component: () => <p>{id}</p> });
          r.nav(e(id, section, route));
        }
      },
    };
    window.history.replaceState(null, "", "/clean-up");
    await act(async () =>
      root.render(<Shell modules={[...webModules, mod as never]} client={client()} />),
    );
    expect(button("Clean up")?.getAttribute("aria-expanded")).toBe("true");
    expect(button("Audit")).toBeDefined();
    expect(button("Automation")).toBeDefined();
  });
});

describe("help menu", () => {
  it("opens the keyboard shortcuts from the Help menu", async () => {
    await mount("/");
    await click(container.querySelector<HTMLButtonElement>(".diq-shell__helpbtn"));
    await click(
      [...container.querySelectorAll('[role="menuitem"]')].find((b) =>
        b.textContent?.startsWith("Keyboard shortcuts"),
      ) ?? null,
    );
    expect(container.ownerDocument.querySelector('[role="dialog"]')?.textContent).toContain("Ctrl");
  });
});

describe("account block", () => {
  it("names the account and signs out through the API", async () => {
    await mount("/");
    await click(container.querySelector<HTMLButtonElement>(".diq-shell__profile"));
    await click(
      [...container.querySelectorAll('[role="menuitem"]')].find((b) =>
        b.textContent?.startsWith("Sign out"),
      ) ?? null,
    );
    expect(calls.find((c) => c.path === "/auth/logout")).toMatchObject({
      method: "POST",
      csrf: "csrf-1",
    });
    expect(window.location.pathname).toBe("/sign-in");
    expect(container.textContent).toContain("Sign in to activeDIQ");
    expect(container.textContent).not.toContain("Ada Byron");
  });

  it("links the account menu to My profile", async () => {
    await mount("/");
    await click(container.querySelector<HTMLButtonElement>(".diq-shell__profile"));
    await click(
      [...container.querySelectorAll('[role="menuitem"]')].find(
        (b) => b.textContent === "My profile",
      ) ?? null,
    );
    expect(window.location.pathname).toBe("/me");
  });

  it("stays signed in, and says so, when the server does not confirm the sign-out", async () => {
    logoutStatus = 500;
    await mount("/");
    await click(container.querySelector<HTMLButtonElement>(".diq-shell__profile"));
    await click(
      [...container.querySelectorAll('[role="menuitem"]')].find((b) =>
        b.textContent?.startsWith("Sign out"),
      ) ?? null,
    );
    expect(window.location.pathname).toBe("/");
    expect(container.querySelector('[role="alert"]')?.textContent).toContain(
      "You are still signed in",
    );
  });
});
