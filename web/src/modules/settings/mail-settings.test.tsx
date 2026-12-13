// @vitest-environment jsdom
/* eslint-disable @typescript-eslint/no-non-null-assertion -- tests assert on fixtures they just built */
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { API_BASE_URL, createApiClient } from "../../api/client";
import { collectContributions } from "../../app/modules";
import { settingsModule } from ".";
import { MailSettingsPage } from "./mail-settings-page";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

// Fixtures live in tests only (CLAUDE.md rule 6).
const MARKER = "S3cret-marker-password";
const relay = {
  host: "smtp.lab.test",
  port: 587,
  security: "starttls",
  from: "activediq@lab.test",
  plaintextOptIn: false,
  username: "svc-mail",
  passwordSet: true,
};
const configured = { allowedDomains: ["a.test", "b.test"], relay };

interface Call {
  method: string;
  path: string;
  body: Record<string, unknown> | undefined;
}
let calls: Call[];
let settings: unknown;
let permissions: string[];
let respond: (c: Call) => Response | undefined;
let container: HTMLElement;
let root: Root;

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": status >= 400 ? "application/problem+json" : "application/json" },
  });
const problem = (status: number, type = "about:blank", traceId?: string) =>
  json(status, { type, title: "Problem title", status, ...(traceId ? { traceId } : {}) });

const client = createApiClient({
  baseUrl: "http://localhost/api/v1",
  fetch: async (request) => {
    const path = new URL(request.url).pathname.replace(API_BASE_URL, "");
    const text = await request.text();
    const call: Call = {
      method: request.method,
      path,
      body: text === "" ? undefined : (JSON.parse(text) as Record<string, unknown>),
    };
    calls.push(call);
    const own = respond(call);
    if (own) return own;
    if (path === "/auth/session") return json(200, { permissions });
    if (path === "/notify/settings" && call.method === "GET") return json(200, settings);
    if (path === "/auth/step-up") return new Response(null, { status: 204 });
    return json(200, { version: 7 });
  },
});

beforeEach(() => {
  calls = [];
  settings = configured;
  permissions = ["notify.settings.read", "notify.settings.update"];
  respond = () => undefined;
  container = document.createElement("div");
  document.body.append(container);
  root = createRoot(container);
});
afterEach(() => {
  act(() => root.unmount());
  container.remove();
});

const flush = async () => {
  for (let i = 0; i < 8; i++) await act(async () => new Promise((r) => setTimeout(r, 0)));
};
const mount = async () => {
  act(() => root.render(<MailSettingsPage client={client} />));
  await flush();
};
const text = () => document.body.textContent ?? "";
const button = (name: string) =>
  [...document.querySelectorAll("button")].find((b) => b.textContent === name);
const press = async (name: string) => {
  await act(async () => button(name)!.click());
  await flush();
};
const input = (label: string) => {
  const l = [...document.querySelectorAll("label")].find((e) => e.textContent === label)!;
  return document.getElementById(l.htmlFor) as HTMLInputElement;
};
const type = (label: string, value: string) =>
  act(() => {
    const el = input(label);
    const proto = el instanceof HTMLSelectElement ? HTMLSelectElement : HTMLInputElement;
    Object.getOwnPropertyDescriptor(proto.prototype, "value")!.set!.call(el, value);
    el.dispatchEvent(
      new Event(el instanceof HTMLSelectElement ? "change" : "input", { bubbles: true }),
    );
  });
const writes = () => calls.filter((c) => c.method === "PUT");

describe("mail settings", () => {
  it("shows skeleton rows while loading", () => {
    act(() => root.render(<MailSettingsPage client={client} />));
    expect(document.querySelector('[aria-label="Loading mail settings"]')).not.toBeNull();
    expect(button("Edit")).toBeUndefined();
  });

  it("shows the stored values and never a password", async () => {
    await mount();
    expect(text()).toContain("smtp.lab.test");
    expect(text()).toContain("svc-mail, password set");
    expect(text()).toContain("b.test");
    await press("Edit");
    expect(input("Password").value).toBe("");
    expect(input("Password").type).toBe("password");
  });

  it("shows the empty state with one action and no values", async () => {
    settings = { allowedDomains: [] };
    await mount();
    expect(text()).toContain("No mail server is set");
    expect(button("Edit")).toBeUndefined();
    await press("Set up mail");
    expect(input("Server").value).toBe("");
  });

  it("is read-only without the update permission", async () => {
    permissions = ["notify.settings.read"];
    await mount();
    expect(text()).toContain("Only the tenant owner can change these settings.");
    expect(button("Edit")).toBeUndefined();
  });

  it("shows no values without the read permission", async () => {
    respond = (c) => (c.path === "/notify/settings" ? problem(403) : undefined);
    await mount();
    expect(text()).toContain("You do not have access to mail settings");
    expect(text()).not.toContain("smtp.lab.test");
    expect(button("Edit")).toBeUndefined();
  });

  it("shows the trace ID on a load error and retries", async () => {
    let fail = true;
    respond = (c) =>
      fail && c.path === "/notify/settings" ? problem(500, "about:blank", "trace-42") : undefined;
    await mount();
    expect(text()).toContain("trace-42");
    fail = false;
    await press("Try again");
    expect(text()).toContain("smtp.lab.test");
  });

  it("keeps every domain on a relay-only edit and leaves the login alone", async () => {
    await mount();
    await press("Edit");
    await type("Server", "mail.lab.test");
    await press("Save");
    expect(writes()).toHaveLength(1);
    expect(writes()[0]!.body).toEqual({
      allowedDomains: ["a.test", "b.test"],
      relay: {
        host: "mail.lab.test",
        security: "starttls",
        from: relay.from,
        plaintextOptIn: false,
      },
    });
    expect(text()).toContain("Saved (version 7).");
    expect(document.querySelector('[role="dialog"]')).toBeNull();
  });

  it("sets the login in its own call and keeps the password out of everything else", async () => {
    await mount();
    await press("Edit");
    await type("Password", MARKER);
    await press("Save");
    expect(writes().map((c) => c.path)).toEqual([
      "/notify/settings",
      "/notify/settings/credentials",
    ]);
    expect(JSON.stringify(writes()[0]!.body)).not.toContain(MARKER);
    expect(writes()[1]!.body).toEqual({ username: "svc-mail", password: MARKER });
    expect(document.body.innerHTML).not.toContain(MARKER);
    await press("Edit");
    expect(input("Password").value).toBe("");
  });

  it("warns that a new endpoint drops the stored login, and can clear it", async () => {
    await mount();
    await press("Edit");
    await type("Server", "other.lab.test");
    expect(text()).toContain("removes the stored sign-in");
    const remove = document.querySelectorAll<HTMLInputElement>('input[type="checkbox"]')[1]!;
    await act(async () => remove.click());
    await press("Save");
    expect(writes()).toHaveLength(1);
    expect(writes()[0]!.body!["clearCredentials"]).toBe(true);
  });

  it("asks for the authenticator code, then saves", async () => {
    let fresh = false;
    respond = (c) => {
      if (c.path === "/auth/step-up") fresh = true;
      return c.method === "PUT" && !fresh ? problem(401, "/problems/step-up-required") : undefined;
    };
    await mount();
    await press("Edit");
    await press("Save");
    expect(text()).toContain("Confirm it is you");
    await type("Authenticator code", "123456");
    await press("Save");
    expect(calls.find((c) => c.path === "/auth/step-up")!.body).toEqual({ code: "123456" });
    expect(text()).toContain("Saved (version 7).");
  });

  it("says exactly what was saved when only the login fails, and keeps the form", async () => {
    respond = (c) => (c.path === "/notify/settings/credentials" ? problem(500) : undefined);
    await mount();
    await press("Edit");
    await type("Password", MARKER);
    await press("Save");
    expect(text()).toContain("The settings were saved, but the sign-in was not");
    expect(input("Password").value).toBe(MARKER);
    expect(text()).not.toContain("Saved (version");
  });

  it("offers a reload on a conflict", async () => {
    respond = (c) => (c.method === "PUT" ? problem(409) : undefined);
    await mount();
    await press("Edit");
    await press("Save");
    await press("Reload");
    expect(document.querySelector('[role="dialog"]')).toBeNull();
    expect(calls.filter((c) => c.method === "GET" && c.path === "/notify/settings")).toHaveLength(
      2,
    );
  });

  it("shows each field's error and sends nothing", async () => {
    await mount();
    await press("Edit");
    await type("Server", "smtp://x");
    await type("Port", "0");
    await type("From address", "nobody");
    await press("Save");
    for (const message of ["without a scheme", "from 1 to 65535", "Enter one e-mail address"]) {
      expect(text()).toContain(message);
    }
    await type("Security", "none");
    expect(text()).toContain("Sign-in needs STARTTLS or TLS");
    await press("Save");
    expect(text()).toContain("Unencrypted mail needs the box below ticked.");
    expect(writes()).toHaveLength(0);
  });

  it("refuses an emptied user name instead of reporting the login changed", async () => {
    await mount();
    await press("Edit");
    await type("User name", "");
    await press("Save");
    expect(text()).toContain("To remove the stored sign-in");
    expect(writes()).toHaveLength(0);
  });

  it("registers a nav and palette entry that need the read permission", () => {
    const c = collectContributions([settingsModule]);
    expect(c.nav[0]).toMatchObject({ route: "/settings/mail", requires: "notify.settings.read" });
    expect(c.palette[0]!.route).toBe("/settings/mail");
  });
});
