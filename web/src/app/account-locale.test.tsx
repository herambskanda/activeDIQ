// @vitest-environment jsdom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { API_BASE_URL, createApiClient } from "../api/client";
import { defineCatalogue, registerLocale } from "./i18n";
import { currentLocale, resetLocale } from "./i18n/locale";
import type { WebModule } from "./modules";
import { applyAccountLocale } from "./session";
import { Shell } from "./shell";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const json = (status: number, body?: unknown) =>
  new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });

type Profile = { status: number; language?: string };
let profile: Profile;
let paths: string[];

const client = () =>
  createApiClient({
    baseUrl: "http://localhost/api/v1",
    fetch: async (req) => {
      const path = new URL(req.url).pathname.replace(API_BASE_URL, "");
      paths.push(path);
      if (path === "/auth/csrf") return json(200, { header: "X-CSRF-Token", value: "c" });
      if (path === "/account/profile") {
        return profile.status === 200
          ? json(200, {
              id: "00000000-0000-4000-8000-000000000001",
              displayName: "Admin",
              ...(profile.language === undefined ? {} : { language: profile.language }),
            })
          : json(profile.status, { type: "about:blank", title: "x", status: profile.status });
      }
      if (path === "/auth/logout") return new Response(null, { status: 204 });
      return json(404, { type: "about:blank", title: "nf", status: 404 });
    },
  });

// The shell draws nothing without a route.
const home: WebModule = {
  id: "home",
  register: (r) => r.route({ path: "/", component: () => null }),
};

beforeEach(() => {
  resetLocale();
  registerLocale(defineCatalogue("account-locale-test", { a: "A" }), "de", {});
  paths = [];
  profile = { status: 200 };
});

describe("applyAccountLocale", () => {
  it("passes the saved account language to initLocale", async () => {
    profile = { status: 200, language: "de" };
    expect(await applyAccountLocale(client(), ["en-US"])).toBe("de");
    expect(currentLocale()).toBe("de");
    expect(document.documentElement.lang).toBe("de");
  });

  it("falls back to Accept-Language when the account has no language", async () => {
    expect(await applyAccountLocale(client(), ["de-DE"])).toBe("de");
  });

  it("leaves the locale alone when the profile is unavailable", async () => {
    profile = { status: 500 };
    expect(await applyAccountLocale(client(), ["de"])).toBeUndefined();
    expect(currentLocale()).toBe("en");
  });
});

describe("Shell start-up", () => {
  let container: HTMLElement;
  let root: Root;
  beforeEach(() => {
    container = document.createElement("div");
    document.body.append(container);
    root = createRoot(container);
  });
  afterEach(() => {
    act(() => root.unmount());
    container.remove();
  });

  it("fetches the profile once the session is confirmed and applies its language", async () => {
    profile = { status: 200, language: "de" };
    await act(async () => {
      root.render(<Shell modules={[]} client={client()} />);
    });
    expect(paths).toContain("/account/profile");
    expect(paths.indexOf("/auth/csrf")).toBeLessThan(paths.indexOf("/account/profile"));
    expect(currentLocale()).toBe("de");
  });

  it("drops the account's saved language on sign-out", async () => {
    profile = { status: 200, language: "de" };
    await act(async () => {
      root.render(<Shell modules={[home]} client={client()} />);
    });
    expect(currentLocale()).toBe("de");
    await act(async () =>
      container.querySelector<HTMLButtonElement>(".diq-shell__profile")?.click(),
    );
    await act(async () =>
      [...container.querySelectorAll<HTMLButtonElement>('[role="menuitem"]')]
        .find((b) => b.textContent?.startsWith("Sign out"))
        ?.click(),
    );
    await act(() => vi.waitFor(() => expect(window.location.pathname).toBe("/sign-in")));
    expect(currentLocale()).toBe("en");
    expect(document.documentElement.lang).toBe("en");
  });
});
